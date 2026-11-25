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
	"fmt"
	"io/fs"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/athoune/perquisition/internal/engine"
)

// maxStatBytes bounds the /proc/stat read. It is a var, like the other
// collector budgets, so a test can exercise the cap without a 1 MiB fixture.
var maxStatBytes int64 = 1 << 20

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
	} else {
		notes = append(notes, "/proc/uptime is missing or unreadable: uptime unknown")
	}
	if v, ok := readLoadAvg(ctx); ok {
		out.LoadAvg = v
		reads++
	} else {
		notes = append(notes, "/proc/loadavg is missing or unreadable: load averages unknown")
	}

	p, absent, unusable := readPressure(ctx)
	switch {
	case p != nil:
		out.Pressure = p
		if len(absent) > 0 {
			notes = append(notes, "pressure unavailable for: "+strings.Join(absent, ", "))
		}
		if len(unusable) > 0 {
			notes = append(notes, "pressure files present but unusable: "+strings.Join(unusable, ", "))
		}
	case len(unusable) > 0:
		// Files that exist but do not parse mean the kernel has PSI: guessing
		// "kernel < 4.20" here would invent a cause (SPECS.md §1.3).
		notes = append(notes, "PSI files present but unusable: "+strings.Join(unusable, ", "))
		if len(absent) > 0 {
			notes = append(notes, "pressure unavailable for: "+strings.Join(absent, ", "))
		}
	default:
		notes = append(notes, "PSI unavailable (kernel < 4.20 or CONFIG_PSI disabled)")
	}

	first, cpus, truncated, err := readStat(ctx)
	if err == nil {
		reads++
		out.Stat = &statData{CPUs: cpus}
		if truncated {
			// A documented bound, like the 4 KB parameter cap of §6.8: the
			// percentages are complete (the aggregate line comes first), only
			// the CPU count is a lower bound, so this is a note, not a status.
			notes = append(notes, fmt.Sprintf(
				"/proc/stat was cut at the %d-byte read budget: the CPU count is a lower bound",
				maxStatBytes))
		}
	} else {
		notes = append(notes, "/proc/stat is unreadable: "+err.Error())
	}

	if out.Stat != nil {
		out.Stat.SinceBoot = first.percentages(&notes, true)

		if ctx.Sample > 0 {
			// Sleep on the context too: a collector must not outlive its deadline
			// just because --sample is long.
			timer := time.NewTimer(ctx.Sample)
			select {
			case <-timer.C:
				if second, _, _, err := readStat(ctx); err == nil {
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
	v, err := parseFiniteFloat(fields[index])
	if err != nil {
		return 0, false
	}
	return v, true
}

// parseFiniteFloat rejects NaN and ±Inf. They are not measurements, and
// encoding/json refuses them: one hostile file would otherwise turn into a
// fatal audit instead of a null field (SPECS.md §1.3).
func parseFiniteFloat(s string) (float64, error) {
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, err
	}
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, errors.New("not a finite number")
	}
	return v, nil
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
		v, err := parseFiniteFloat(fields[i])
		if err != nil {
			return nil, false
		}
		values[i] = v
	}
	return &loadAvg{One: values[0], Five: values[1], Fifteen: values[2]}, true
}

// readPressure reads the three PSI files. Absent and unusable are kept apart:
// "the kernel has no PSI" and "the file is not what we expect" are different
// facts, and only the first one justifies guessing a kernel version.
func readPressure(ctx *engine.Context) (p *pressure, absent, unusable []string) {
	p = &pressure{}
	found := false
	// Explicit rather than a map loop: map iteration order would make the
	// two lists non-deterministic.
	for _, f := range []struct {
		name string
		path string
		dst  **psi
	}{
		{"cpu", "/proc/pressure/cpu", &p.CPU},
		{"io", "/proc/pressure/io", &p.IO},
		{"memory", "/proc/pressure/memory", &p.Memory},
	} {
		v, present := readPSIFile(ctx, f.path)
		switch {
		case v != nil:
			*f.dst, found = v, true
		case present:
			unusable = append(unusable, f.name)
		default:
			absent = append(absent, f.name)
		}
	}
	if !found {
		return nil, absent, unusable
	}
	return p, absent, unusable
}

// readPSIFile parses one /proc/pressure file. present distinguishes "no such
// file" (old kernel) from "the file is there but says nothing we can use".
// A malformed line is dropped whole: a value we could not parse is unknown,
// and 0.0 would read as "no pressure" (SPECS.md §1.3).
func readPSIFile(ctx *engine.Context, path string) (p *psi, present bool) {
	b, _, err := ctx.Root.ReadFileLimited(path, 16<<10)
	if err != nil {
		return nil, !errors.Is(err, fs.ErrNotExist)
	}
	out := &psi{}
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		parsed, ok := parsePSILine(fields[1:])
		if !ok {
			continue
		}
		switch fields[0] {
		case "some":
			out.Some = parsed
		case "full":
			out.Full = parsed
		}
	}
	if out.Some == nil && out.Full == nil {
		return nil, true
	}
	return out, true
}

// parsePSILine parses "avg10=… avg60=… avg300=… total=…". An unparsable or
// non-finite average invalidates the line; an unparsable total is left null,
// because null is exactly what "unknown" means here.
func parsePSILine(fields []string) (*psiLine, bool) {
	line := &psiLine{}
	for _, f := range fields {
		key, value, ok := strings.Cut(f, "=")
		if !ok {
			return nil, false
		}
		var err error
		switch key {
		case "avg10":
			line.Avg10, err = parseFiniteFloat(value)
		case "avg60":
			line.Avg60, err = parseFiniteFloat(value)
		case "avg300":
			line.Avg300, err = parseFiniteFloat(value)
		case "total":
			if v, e := strconv.ParseUint(value, 10, 64); e == nil {
				line.Total = &v
			}
		}
		if err != nil {
			return nil, false
		}
	}
	return line, true
}

// counters is the aggregate cpu line of /proc/stat.
type counters struct {
	values []uint64
	valid  int
}

func readStat(ctx *engine.Context) (counters, int, bool, error) {
	b, truncated, err := ctx.Root.ReadFileLimited("/proc/stat", maxStatBytes)
	if err != nil {
		return counters{}, 0, false, err
	}
	lines := strings.Split(string(b), "\n")
	if truncated && len(lines) > 0 && lines[len(lines)-1] != "" {
		// The fragment our own budget left behind starts with "cpu" like any
		// per-CPU line: counting it would invent a processor that does not
		// exist (SPECS.md §1.3).
		lines = lines[:len(lines)-1]
	}
	var out counters
	cpus := 0
	for _, line := range lines {
		switch {
		case strings.HasPrefix(line, "cpu "):
			fields := strings.Fields(line)[1:]
			out.values = make([]uint64, len(fields))
			for i, f := range fields {
				v, err := strconv.ParseUint(f, 10, 64)
				if err != nil {
					return counters{}, 0, truncated, err
				}
				out.values[i] = v
			}
			out.valid = len(fields)
		case strings.HasPrefix(line, "cpu"):
			cpus++
		}
	}
	if out.valid == 0 {
		return counters{}, 0, truncated, errors.New("no aggregate cpu line in /proc/stat")
	}
	return out, cpus, truncated, nil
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
	// sinceBoot is always computed when /proc/stat is readable, so this note
	// appears once even when sampling is disabled: "the kernel does not say"
	// must not depend on a flag the operator passed.
	if out.Steal == nil && sinceBoot {
		*notes = append(*notes, "steal unavailable: this kernel does not report the 8th cpu field")
	}
	if out.Idle != nil && out.Iowait != nil {
		busy := 100 - *out.Idle - *out.Iowait
		out.Busy = &busy
	}
	return out
}
