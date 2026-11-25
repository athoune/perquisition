// Package load answers "what was the machine doing at audit time".
//
// Everything here is a cheap file read (SPECS.md §6.5) and it is deliberately
// the one Exclusive collector: its --sample window must not measure the probe's
// own parallel fan-out, or the numbers describe the audit rather than the host.
//
// The trap this package avoids: /proc/loadavg is a decaying average, not a
// since-boot total, and /proc/stat needs two reads to mean anything. Both are
// reported as what they are.
package load

import (
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/athoune/perquisition/internal/engine"
)

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name:        "load",
		Summary:     "Uptime, load average, PSI pressure and per-window CPU/steal percentages",
		RuntimeOnly: true,
		Exclusive:   true,
		Priority:    1,
	}
}

type data struct {
	UptimeSeconds *float64  `json:"uptime_seconds"`
	LoadAvg       *loadAvg  `json:"loadavg"`
	Pressure      *pressure `json:"pressure"`
	Stat          *statData `json:"stat"`
}

type loadAvg struct {
	One     float64 `json:"1m"`
	Five    float64 `json:"5m"`
	Fifteen float64 `json:"15m"`
}

type pressure struct {
	CPU    *psi `json:"cpu"`
	IO     *psi `json:"io"`
	Memory *psi `json:"memory"`
}

type psi struct {
	Some *psiLine `json:"some"`
	Full *psiLine `json:"full"`
}

type psiLine struct {
	Avg10  float64 `json:"avg10"`
	Avg60  float64 `json:"avg60"`
	Avg300 float64 `json:"avg300"`
	Total  *uint64 `json:"total_us"`
}

type statData struct {
	// CPUs is the number of per-CPU lines in /proc/stat.
	CPUs int `json:"cpus"`
	// Window is the --sample delta. Null when sampling is disabled or the
	// deadline arrived before the second read.
	Window *usage `json:"window"`
	// SinceBoot is the same percentages over the machine's whole life, given
	// for context: it is what makes a "steal 3%" number interpretable.
	SinceBoot *usage `json:"since_boot"`
}

type usage struct {
	User    *float64 `json:"user"`
	Nice    *float64 `json:"nice"`
	System  *float64 `json:"system"`
	Idle    *float64 `json:"idle"`
	Iowait  *float64 `json:"iowait"`
	IRQ     *float64 `json:"irq"`
	SoftIRQ *float64 `json:"softirq"`
	// Steal is field 8 of the cpu line. Kernels older than 2.6.11 and some
	// virtualised builds do not have it; null means "the kernel did not say",
	// not "zero".
	Steal     *float64 `json:"steal"`
	Guest     *float64 `json:"guest"`
	GuestNice *float64 `json:"guest_nice"`
	// Busy is 100 - idle - iowait: the CPU did something other than wait.
	Busy *float64 `json:"busy"`
}

func (c *collector) Collect(ctx *engine.Context) *engine.Result {
	out := data{}
	var notes []string
	reads := 0

	if v, ok := readFloat(ctx, "/proc/uptime", 0); ok {
		out.UptimeSeconds = &v
		reads++
	}
	if v, ok := readLoadAvg(ctx); ok {
		out.LoadAvg = v
		reads++
	}
	if p, missing := readPressure(ctx); p != nil {
		out.Pressure = p
		if len(missing) > 0 {
			notes = append(notes, "pressure unavailable for: "+strings.Join(missing, ", "))
		}
	} else {
		notes = append(notes, "PSI unavailable (kernel < 4.20 or CONFIG_PSI disabled)")
	}

	first, cpus, err := readStat(ctx)
	if err == nil {
		reads++
		out.Stat = &statData{CPUs: cpus}
	}

	if out.Stat != nil {
		out.Stat.SinceBoot = first.percentages(&notes, true)

		if ctx.Sample > 0 {
			// Sleep on the context too: a collector must not outlive its deadline
			// just because --sample is long.
			timer := time.NewTimer(ctx.Sample)
			select {
			case <-timer.C:
				if second, _, err := readStat(ctx); err == nil {
					out.Stat.Window = second.delta(first).percentages(&notes, false)
				} else {
					notes = append(notes, "second /proc/stat read failed: "+err.Error())
				}
			case <-ctx.Done():
				timer.Stop()
				notes = append(notes, "sample window interrupted by the collector deadline")
			}
		} else {
			notes = append(notes, "sampling disabled (--sample 0): only since-boot percentages are reported")
		}
	}

	if reads == 0 {
		return engine.Failed(engine.CodeNotFound, "/proc is not readable on this host", nil)
	}

	res := engine.OK(out)
	for _, note := range notes {
		res = res.WithNote(note)
	}
	return res
}

// readFloat reads the first whitespace-separated number of a file at the given
// field index. /proc/uptime has two fields and we want the first.
func readFloat(ctx *engine.Context, path string, index int) (float64, bool) {
	b, _, err := ctx.Root.ReadFileLimited(path, 4096)
	if err != nil {
		return 0, false
	}
	fields := strings.Fields(string(b))
	if index >= len(fields) {
		return 0, false
	}
	v, err := strconv.ParseFloat(fields[index], 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func readLoadAvg(ctx *engine.Context) (*loadAvg, bool) {
	b, _, err := ctx.Root.ReadFileLimited("/proc/loadavg", 4096)
	if err != nil {
		return nil, false
	}
	fields := strings.Fields(string(b))
	if len(fields) < 3 {
		return nil, false
	}
	values := make([]float64, 3)
	for i := 0; i < 3; i++ {
		v, err := strconv.ParseFloat(fields[i], 64)
		if err != nil {
			return nil, false
		}
		values[i] = v
	}
	return &loadAvg{One: values[0], Five: values[1], Fifteen: values[2]}, true
}

func readPressure(ctx *engine.Context) (*pressure, []string) {
	p := &pressure{}
	var missing []string
	found := false

	// Explicit rather than a map loop: the map iteration order would make the
	// "missing" list non-deterministic.
	if v := readPSIFile(ctx, "/proc/pressure/cpu"); v != nil {
		p.CPU, found = v, true
	} else {
		missing = append(missing, "cpu")
	}
	if v := readPSIFile(ctx, "/proc/pressure/io"); v != nil {
		p.IO, found = v, true
	} else {
		missing = append(missing, "io")
	}
	if v := readPSIFile(ctx, "/proc/pressure/memory"); v != nil {
		p.Memory, found = v, true
	} else {
		missing = append(missing, "memory")
	}
	if !found {
		return nil, missing
	}
	return p, missing
}

func readPSIFile(ctx *engine.Context, path string) *psi {
	b, _, err := ctx.Root.ReadFileLimited(path, 16<<10)
	if err != nil {
		return nil
	}
	out := &psi{}
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		line := &psiLine{}
		for _, f := range fields[1:] {
			key, value, ok := strings.Cut(f, "=")
			if !ok {
				continue
			}
			switch key {
			case "avg10":
				line.Avg10, _ = strconv.ParseFloat(value, 64)
			case "avg60":
				line.Avg60, _ = strconv.ParseFloat(value, 64)
			case "avg300":
				line.Avg300, _ = strconv.ParseFloat(value, 64)
			case "total":
				if v, err := strconv.ParseUint(value, 10, 64); err == nil {
					line.Total = &v
				}
			}
		}
		switch fields[0] {
		case "some":
			out.Some = line
		case "full":
			out.Full = line
		}
	}
	if out.Some == nil && out.Full == nil {
		return nil
	}
	return out
}

// counters is the aggregate cpu line of /proc/stat.
type counters struct {
	values []uint64
	valid  int
}

func readStat(ctx *engine.Context) (counters, int, error) {
	b, _, err := ctx.Root.ReadFileLimited("/proc/stat", 1<<20)
	if err != nil {
		return counters{}, 0, err
	}
	var out counters
	cpus := 0
	for _, line := range strings.Split(string(b), "\n") {
		switch {
		case strings.HasPrefix(line, "cpu "):
			fields := strings.Fields(line)[1:]
			out.values = make([]uint64, len(fields))
			for i, f := range fields {
				v, err := strconv.ParseUint(f, 10, 64)
				if err != nil {
					return counters{}, 0, err
				}
				out.values[i] = v
			}
			out.valid = len(fields)
		case strings.HasPrefix(line, "cpu"):
			cpus++
		}
	}
	if out.valid == 0 {
		return counters{}, 0, errors.New("no aggregate cpu line in /proc/stat")
	}
	return out, cpus, nil
}

// delta returns second - first, guarding against a kernel that would wrap.
func (c counters) delta(first counters) counters {
	n := min(len(c.values), len(first.values))
	out := counters{values: make([]uint64, n), valid: c.valid}
	for i := 0; i < n; i++ {
		if c.values[i] >= first.values[i] {
			out.values[i] = c.values[i] - first.values[i]
		}
	}
	return out
}

// percentages turns counters into percentages of their own total.
//
// Kernel accounting: guest is already included in user, guest_nice in nice, so
// the total is the sum of the first eight fields only.
func (c counters) percentages(notes *[]string, sinceBoot bool) *usage {
	if c.valid == 0 {
		return nil
	}
	var total uint64
	for i, v := range c.values {
		if i >= 8 {
			break
		}
		total += v
	}
	if total == 0 {
		return nil
	}

	at := func(i int) *float64 {
		if i >= len(c.values) {
			return nil
		}
		v := float64(c.values[i]) * 100 / float64(total)
		return &v
	}

	out := &usage{
		User:      at(0),
		Nice:      at(1),
		System:    at(2),
		Idle:      at(3),
		Iowait:    at(4),
		IRQ:       at(5),
		SoftIRQ:   at(6),
		Steal:     at(7),
		Guest:     at(8),
		GuestNice: at(9),
	}
	if out.Steal == nil && !sinceBoot {
		*notes = append(*notes, "steal unavailable: this kernel does not report the 8th cpu field")
	}
	if out.Idle != nil && out.Iowait != nil {
		busy := 100 - *out.Idle - *out.Iowait
		out.Busy = &busy
	}
	return out
}
