// Package machine answers what kind of machine this is: bare metal or a
// virtual machine, which hypervisor and which cloud platform runs it
// (SPECS.md §6.13).
//
// The audited host is unknown ahead of time, so the collector is a fallback
// ladder: DMI strings, then structured kernel evidence, then
// systemd-detect-virt, then a pure-Go synthesis of whatever the file tiers
// gathered. Every source it consults — including the ones that answered
// "absent" — lands in sources[] with a closed outcome, because a source that
// could not answer is a finding, not something to pass over in silence
// (SPECS.md §1.3).
//
// Two rules shape the verdict:
//
//   - bare metal is a *positive* claim: a hardware-vendor DMI string, a
//     readable /proc/cpuinfo without the hypervisor flag, and no VM-shaped
//     sysfs signal. An absent flag alone reads unknown, never bare metal;
//   - when sources disagree the conflict is the finding. Averaging a
//     hardware-vendor DMI against a hypervisor flag would pick one of two
//     lies, which is exactly what an audit must not do.
package machine

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/config"
	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/execx"
)

// Budgets (SPECS.md §1.4). The spec fixes the two file caps; the directory
// listings are capped here because a hostile tree must not allocate without
// limit, and each cap is a var so a test can exercise it without a huge
// fixture.
const (
	maxDMIBytes     = 4 << 10
	maxCPUInfoBytes = 1 << 20
	maxMACBytes     = 128
)

var (
	maxBlockDevices  = 4096
	maxVirtioDevices = 4096
	maxNICs          = 256
)

// The closed outcome vocabulary of sources[]. A source that could not answer
// says so; it is never omitted (SPECS.md §6.13).
const (
	outcomeRead         = "read"
	outcomeAbsent       = "absent"
	outcomeDenied       = "denied"
	outcomeUnparsable   = "unparsable"
	outcomeNotAttempted = "not_attempted"
	outcomeFailed       = "failed"
)

// The source families of sources[]. Paths are relative to the kernel
// filesystem the source lives in (/sys for dmi and sysfs, /proc for proc) and
// null for exec: data must not carry absolute host paths that vary per run
// (AGENTS.md rule 5).
const (
	srcDMI   = "dmi"
	srcProc  = "proc"
	srcSysfs = "sysfs"
	srcExec  = "exec"
)

// The verdict vocabularies. They are closed on purpose: Phase 2 branches on
// them, so adding a value is a schema decision (SPECS.md §6.13).
const (
	typeBaremetal = "baremetal"
	typeVM        = "vm"
	typeUnknown   = "unknown"

	hvKVM       = "kvm"
	hvQEMU      = "qemu"
	hvXen       = "xen"
	hvVMware    = "vmware"
	hvMicrosoft = "microsoft"
	hvOracle    = "oracle"
	hvBhyve     = "bhyve"
	hvParallels = "parallels"
	hvUnknown   = "unknown"

	platformEC2     = "amazon-ec2"
	platformGCE     = "google-compute-engine"
	platformAzure   = "microsoft-azure"
	platformOpenStk = "openstack"

	confHigh   = "high"
	confMedium = "medium"
	confLow    = "low"
	confNone   = "none"
)

// Independent evidence families, used to decide confidence: two sources that
// agree make a high-confidence verdict, one source alone a medium one.
const (
	tierDMI   = "dmi"
	tierProc  = "proc"
	tierSysfs = "sysfs"
	tierExec  = "exec"
)

// dmiFiles are the identity files under /sys/class/dmi/id, in output order.
// They are the spec's list, not a tunable: a collector that silently stopped
// reading one would drop the evidence the verdict rests on.
var dmiFiles = []string{
	"sys_vendor",
	"product_name",
	"product_version",
	"board_vendor",
	"bios_vendor",
	"chassis_vendor",
	"product_serial",
	"product_uuid",
}

// rootOnlyDMI marks the two 0400 files: they are null without root, and that
// is not a gap in the verdict (SPECS.md §6.13, §7).
var rootOnlyDMI = map[string]bool{
	"product_serial": true,
	"product_uuid":   true,
}

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name:        "machine",
		Summary:     "Bare metal or virtual machine, hypervisor and platform",
		RuntimeOnly: true,
		Privileged:  false,
		Priority:    10,
	}
}

// data is the collector's answer. hypervisor is null only for a bare-metal
// verdict; a VM whose hypervisor no tier could name carries "unknown", never
// null and never a guess.
type data struct {
	Type       string   `json:"type"`
	Hypervisor *string  `json:"hypervisor"`
	Platform   *string  `json:"platform"`
	Confidence string   `json:"confidence"`
	Sources    []source `json:"sources"`
	DMI        dmi      `json:"dmi"`
}

// source is one consulted artifact. Value and Detail are always present in the
// JSON (null when unused): an omitted field reads as "not consulted", which is
// exactly the silent gap the spec forbids.
type source struct {
	Source  string  `json:"source"`
	Path    *string `json:"path"`
	Outcome string  `json:"outcome"`
	Value   *string `json:"value"`
	Detail  *string `json:"detail"`
}

// dmi is every raw identity string, published whatever it maps to. An
// unmapped vendor is evidence, not noise (SPECS.md §6.13).
type dmi struct {
	SysVendor      *string `json:"sys_vendor"`
	ProductName    *string `json:"product_name"`
	ProductVersion *string `json:"product_version"`
	BoardVendor    *string `json:"board_vendor"`
	BiosVendor     *string `json:"bios_vendor"`
	ChassisVendor  *string `json:"chassis_vendor"`
	ProductSerial  *string `json:"product_serial"`
	ProductUUID    *string `json:"product_uuid"`
}

func (d *dmi) set(file string, value *string) {
	switch file {
	case "sys_vendor":
		d.SysVendor = value
	case "product_name":
		d.ProductName = value
	case "product_version":
		d.ProductVersion = value
	case "board_vendor":
		d.BoardVendor = value
	case "bios_vendor":
		d.BiosVendor = value
	case "chassis_vendor":
		d.ChassisVendor = value
	case "product_serial":
		d.ProductSerial = value
	case "product_uuid":
		d.ProductUUID = value
	}
}

// dmiValue is one read identity string, kept for marker matching and for the
// evidence sentence in a conflict note.
type dmiValue struct {
	field string
	value string
}

// run carries one collection. All state is per-call: the collector itself is
// shared by the registry and must stay stateless.
type run struct {
	ctx *engine.Context
	cfg config.Machine

	sources []source
	gaps    []string
	notes   []string

	dmi       dmi
	dmiValues []dmiValue
	dmiUnread bool

	tiers    map[string]bool
	evidence []string

	names        map[string]string // confident hypervisor -> evidence
	qemuHint     bool
	qemuEvidence string
	platforms    map[string]string

	physicalVendor   string
	physicalEvidence string

	flagKnown   bool
	flagPresent bool

	sysfsUnread bool

	exec execState
}

// execState is what the tier-3 helper said, without the raw output noise.
type execState struct {
	attempted bool
	absent    bool
	failed    bool
	name      string // hypervisor named by systemd-detect-virt
	none      bool   // exit 1 / "none": an answer, not a failure
	container string // a container word: evidence, never a hypervisor
	unknown   string // a word this collector does not map
}

func (c *collector) Collect(ctx *engine.Context) *engine.Result {
	// The engine already skips RuntimeOnly collectors in --root mode; this
	// guard keeps a direct call (a test, a future caller) honest too.
	if ctx.Offline {
		return engine.Skipped(engine.CodeOffline, "offline mode: runtime data unavailable")
	}
	if ctx.Config == nil {
		return engine.Failed(engine.CodeInternal, "machine: keywords.yaml is not loaded", nil)
	}

	r := &run{
		ctx:       ctx,
		cfg:       ctx.Config.Machine,
		sources:   []source{},
		tiers:     map[string]bool{},
		names:     map[string]string{},
		platforms: map[string]string{},
	}

	r.readDMI()
	r.readCPUInfo()
	r.readSysfs()

	// The exec tier is consulted only when the file tiers cannot answer, and
	// its outcome is recorded even when it is not attempted.
	pre := r.judge()
	needed, why := r.execNeeded(pre)
	r.readExec(needed, why)

	decision := r.judge()
	out := data{
		Type:       decision.typ,
		Platform:   decision.platform,
		Confidence: decision.confidence,
		Sources:    r.sources,
		DMI:        r.dmi,
	}
	if decision.hypervisor != "" {
		hv := decision.hypervisor
		out.Hypervisor = &hv
	}

	sortSources(out.Sources)

	notes := append(append([]string(nil), r.notes...), decision.notes...)
	return r.finish(out, notes)
}

// finish turns the collected gaps into a status and attaches the notes. A gap
// is a source that should have answered and did not: that is partial, never
// ok-with-a-hole (SPECS.md §6.13, §1.3).
func (r *run) finish(out data, notes []string) *engine.Result {
	var res *engine.Result
	if len(r.gaps) == 0 {
		res = engine.OK(out)
	} else {
		msg := r.gaps[0]
		if len(r.gaps) > 1 {
			msg += fmt.Sprintf(" (and %d more source gap(s))", len(r.gaps)-1)
		}
		res = engine.Partial(engine.CodeIncomplete, msg, out)
		for _, g := range r.gaps[1:] {
			res = res.WithNote(g)
		}
	}
	for _, n := range notes {
		res = res.WithNote(n)
	}
	return res
}

// readDMI reads the identity files, then matches the YAML tables against what
// they said.
func (r *run) readDMI() {
	var serialDenied []string

	for _, file := range dmiFiles {
		path := "class/dmi/id/" + file
		src := source{Source: srcDMI, Path: &path}

		b, truncated, err := r.ctx.Root.ReadFileLimited("/sys/class/dmi/id/"+file, maxDMIBytes)
		switch {
		case err != nil:
			out := outcomeOf(err)
			src.Outcome = out
			src.Detail = detailOf(err)
			switch {
			case out == outcomeAbsent:
				// The file does not exist: an answer, not a gap.
			case out == outcomeDenied && rootOnlyDMI[file] && os.Geteuid() != 0:
				// Mode 0400: expected without root, documented in §7. Any
				// other failure on a serial is still a gap.
				serialDenied = append(serialDenied, file)
			default:
				if !rootOnlyDMI[file] {
					// An unread identity string could have carried a VM
					// marker, so bare metal is no longer claimable.
					r.dmiUnread = true
				}
				r.gaps = append(r.gaps, fmt.Sprintf(
					"%s could not be read (%s): the DMI identity is incomplete", path, out))
			}
		case truncated:
			src.Outcome = outcomeUnparsable
			src.Detail = strptr(fmt.Sprintf(
				"larger than the %d-byte read budget; the value was not trusted", maxDMIBytes))
			if !rootOnlyDMI[file] {
				r.dmiUnread = true
			}
			r.gaps = append(r.gaps, fmt.Sprintf(
				"%s is larger than the %d-byte read budget", path, maxDMIBytes))
		default:
			value := cleanText(string(b))
			src.Outcome = outcomeRead
			if value == "" {
				src.Detail = strptr("file is empty")
			} else {
				src.Value = &value
				r.dmi.set(file, &value)
				r.dmiValues = append(r.dmiValues, dmiValue{field: file, value: value})
			}
		}
		r.sources = append(r.sources, src)
	}

	if len(serialDenied) > 0 {
		sort.Strings(serialDenied)
		r.notes = append(r.notes, fmt.Sprintf(
			"%s denied (mode 0400): left null without root; the type verdict does not depend on the serials",
			strings.Join(serialDenied, ", ")))
	}

	r.matchDMI()
}

// matchDMI applies the keywords.yaml tables to the raw identity strings.
func (r *run) matchDMI() {
	for _, m := range r.cfg.HypervisorMarkers {
		evidence, ok := matchAll(m.Match, r.dmiValues)
		if !ok {
			continue
		}
		name, valid := normalizeHypervisor(m.Hypervisor)
		if !valid {
			r.notes = append(r.notes, fmt.Sprintf(
				"keywords.yaml maps a DMI marker to %q, which is not in the hypervisor vocabulary; the marker is recorded as an anonymous VM signal",
				m.Hypervisor))
			r.addVirtual(tierDMI, fmt.Sprintf("DMI marker %s (%s)", m.Hypervisor, evidence))
			continue
		}
		r.addVirtual(tierDMI, fmt.Sprintf("DMI marker %s (%s)", name, evidence))
		r.recordName(name, evidence)
	}

	for _, m := range r.cfg.PlatformMarkers {
		evidence, ok := matchAll(m.Match, r.dmiValues)
		if !ok {
			continue
		}
		// A platform stamp names the provisioning source, not the machine
		// type: bare-metal cloud instances carry one too. It is published in
		// `platform`, but it does not decide vm/baremetal on its own — the
		// spec's VM markers and the hypervisor flag do that.
		if !validPlatform(m.Platform) {
			r.notes = append(r.notes, fmt.Sprintf(
				"keywords.yaml maps a DMI marker to platform %q, which is not in the platform vocabulary; the platform is left null",
				m.Platform))
			continue
		}
		if _, seen := r.platforms[m.Platform]; !seen {
			r.platforms[m.Platform] = evidence
		}
	}

	for _, vendor := range r.cfg.HardwareVendors {
		evidence, ok := matchAll([]string{vendor}, r.dmiValues)
		if !ok {
			continue
		}
		if r.physicalVendor == "" {
			r.physicalVendor = vendor
			r.physicalEvidence = evidence
		}
	}
}

// readCPUInfo parses the hypervisor flag. The key is architecture dependent
// ("flags" on x86, "Features" on ARM), so both are read and the absent flag is
// itself published as negative evidence (SPECS.md §6.13).
func (r *run) readCPUInfo() {
	path := "cpuinfo"
	src := source{Source: srcProc, Path: &path}

	b, truncated, err := r.ctx.Root.ReadFileLimited("/proc/cpuinfo", maxCPUInfoBytes)
	if err != nil {
		out := outcomeOf(err)
		src.Outcome = out
		src.Detail = detailOf(err)
		r.sources = append(r.sources, src)
		// The spec is explicit: a live host without a readable cpuinfo leaves
		// nothing to evaluate the flag against, and that gap is ours to
		// report, even when the file is simply absent.
		r.gaps = append(r.gaps, fmt.Sprintf(
			"the hypervisor flag could not be evaluated: /proc/cpuinfo is %s", out))
		return
	}

	present, lineFound := scanHypervisorFlag(b)
	switch {
	case lineFound:
		r.flagKnown = true
		r.flagPresent = present
		src.Outcome = outcomeRead
		if present {
			src.Value = strptr("hypervisor")
			r.addVirtual(tierProc, "the hypervisor flag in /proc/cpuinfo")
		} else {
			src.Value = strptr("no hypervisor flag")
		}
		if truncated {
			r.notes = append(r.notes, fmt.Sprintf(
				"/proc/cpuinfo was cut at the %d-byte read budget; the flags line was read before the cut",
				maxCPUInfoBytes))
		}
	case truncated:
		src.Outcome = outcomeUnparsable
		src.Detail = strptr(fmt.Sprintf(
			"read cut at the %d-byte budget before any flags/Features line: absence of the hypervisor flag is not conclusive",
			maxCPUInfoBytes))
		r.gaps = append(r.gaps, "the hypervisor flag could not be evaluated: /proc/cpuinfo exceeded the read budget before its flags line")
	default:
		src.Outcome = outcomeUnparsable
		src.Detail = strptr("no flags (x86) or Features (ARM) line: the hypervisor flag cannot be evaluated")
		r.gaps = append(r.gaps, "the hypervisor flag could not be evaluated: /proc/cpuinfo carries no flags/Features line")
	}
	r.sources = append(r.sources, src)
}

// readSysfs reads the structured kernel evidence that does not need exec.
func (r *run) readSysfs() {
	r.readHypervisorType()
	r.readQEMUFwCfg()
	r.readBlock()
	r.readVirtio()
	r.readNICs()
}

func (r *run) readHypervisorType() {
	const path = "hypervisor/type"
	b, truncated, err := r.ctx.Root.ReadFileLimited("/sys/hypervisor/type", maxDMIBytes)
	if err != nil {
		r.addErrSource(srcSysfs, path, err, true)
		return
	}
	if truncated {
		r.addBudgetSource(srcSysfs, path, fmt.Sprintf(
			"larger than the %d-byte read budget", maxDMIBytes))
		return
	}
	value := cleanText(string(b))
	if value == "" {
		r.addSource(srcSysfs, path, outcomeRead, nil, strptr("file is empty"))
		return
	}
	r.addSource(srcSysfs, path, outcomeRead, &value, nil)
	// The file exists on a virtualized kernel; a value it carries is a VM
	// signal even when the word is outside the hypervisor vocabulary.
	evidence := "/sys/hypervisor/type reads " + strconv.Quote(value)
	r.addVirtual(tierSysfs, evidence)
	if name, ok := normalizeHypervisor(value); ok {
		r.recordName(name, evidence)
	}
}

func (r *run) readQEMUFwCfg() {
	const path = "firmware/qemu_fw_cfg"
	if _, err := r.ctx.Root.Stat("/sys/firmware/qemu_fw_cfg"); err != nil {
		r.addErrSource(srcSysfs, path, err, true)
		return
	}
	present := "present"
	r.addSource(srcSysfs, path, outcomeRead, &present, nil)
	evidence := "/sys/firmware/qemu_fw_cfg is present"
	r.addVirtual(tierSysfs, evidence)
	r.recordName(hvQEMU, evidence)
}

func (r *run) readBlock() {
	const path = "block"
	entries, err := r.ctx.Root.ReadDir("/sys/block")
	if err != nil {
		r.addErrSource(srcSysfs, path, err, true)
		return
	}
	if len(entries) > maxBlockDevices {
		r.addBudgetSource(srcSysfs, path, fmt.Sprintf(
			"/sys/block lists more than the %d-device budget: the virtio check is a lower bound", maxBlockDevices))
		entries = entries[:maxBlockDevices]
	}

	var virtio []string
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, "vd") || strings.HasPrefix(name, "xvd") {
			virtio = append(virtio, name)
		}
	}
	if len(virtio) == 0 {
		detail := fmt.Sprintf("%d block devices, none named vd*/xvd*", len(entries))
		r.addSource(srcSysfs, path, outcomeRead, nil, &detail)
		return
	}
	sort.Strings(virtio)
	value := strings.Join(virtio, ",")
	r.addSource(srcSysfs, path, outcomeRead, &value, nil)
	r.addVirtual(tierSysfs, "/sys/block lists the virtio-shaped device "+virtio[0])
}

func (r *run) readVirtio() {
	const path = "bus/virtio/devices"
	entries, err := r.ctx.Root.ReadDir("/sys/bus/virtio/devices")
	if err != nil {
		r.addErrSource(srcSysfs, path, err, true)
		return
	}
	if len(entries) > maxVirtioDevices {
		r.addBudgetSource(srcSysfs, path, fmt.Sprintf(
			"/sys/bus/virtio/devices lists more than the %d-device budget: the virtio check is a lower bound", maxVirtioDevices))
		entries = entries[:maxVirtioDevices]
	}

	count := strconv.Itoa(len(entries))
	if len(entries) == 0 {
		r.addSource(srcSysfs, path, outcomeRead, &count, strptr("no virtio devices"))
		return
	}
	r.addSource(srcSysfs, path, outcomeRead, &count, nil)
	r.addVirtual(tierSysfs, fmt.Sprintf("/sys/bus/virtio/devices lists %d virtio device(s)", len(entries)))
}

func (r *run) readNICs() {
	const path = "class/net"
	entries, err := r.ctx.Root.ReadDir("/sys/class/net")
	if err != nil {
		r.addErrSource(srcSysfs, path, err, true)
		return
	}
	total := len(entries)
	if total > maxNICs {
		r.addBudgetSource(srcSysfs, path, fmt.Sprintf(
			"/sys/class/net lists more than the %d-interface budget: the OUI check is a lower bound", maxNICs))
		entries = entries[:maxNICs]
	}

	count := strconv.Itoa(len(entries))
	var detail *string
	if total > maxNICs {
		detail = strptr(fmt.Sprintf("listing capped at %d interfaces", maxNICs))
	}
	r.addSource(srcSysfs, path, outcomeRead, &count, detail)

	for _, e := range entries {
		r.readNIC(e.Name())
	}
}

func (r *run) readNIC(name string) {
	path := "class/net/" + name + "/address"
	b, truncated, err := r.ctx.Root.ReadFileLimited("/sys/class/net/"+name+"/address", maxMACBytes)
	if err != nil {
		out := outcomeOf(err)
		src := source{Source: srcSysfs, Path: &path, Outcome: out, Detail: detailOf(err)}
		if out == outcomeAbsent {
			src.Detail = strptr("interface disappeared between listing and read")
		} else {
			// An unread address could have carried a virtual OUI.
			r.sysfsUnread = true
			r.gaps = append(r.gaps, fmt.Sprintf(
				"%s could not be read (%s): the NIC OUI check is incomplete", path, out))
		}
		r.sources = append(r.sources, src)
		return
	}
	if truncated {
		r.addBudgetSource(srcSysfs, path, fmt.Sprintf(
			"longer than the %d-byte MAC budget", maxMACBytes))
		return
	}

	oui, ok := parseOUI(string(b))
	if !ok {
		// A TUN/WireGuard/InfiniBand interface has no 48-bit Ethernet
		// address. That is an answer — there is simply no OUI to check —
		// and calling it a gap would turn a normal host into a partial
		// audit (AGENTS.md rule 8). The raw value is never published: only
		// an OUI is ever evidence (SPECS.md §6.13).
		detail := "not a 48-bit Ethernet address: no OUI to check for a virtual prefix"
		if strings.TrimSpace(string(b)) == "" {
			detail = "no hardware address: no OUI to check for a virtual prefix"
		}
		src := source{
			Source:  srcSysfs,
			Path:    &path,
			Outcome: outcomeRead,
			Detail:  &detail,
		}
		r.sources = append(r.sources, src)
		return
	}
	r.addSource(srcSysfs, path, outcomeRead, &oui, nil)

	hypervisor, found := r.ouiHypervisor(oui)
	if !found {
		return
	}
	evidence := fmt.Sprintf("NIC %s has the virtual OUI %s", name, oui)
	r.addVirtual(tierSysfs, evidence)
	if hypervisor == "" {
		return
	}
	r.recordName(hypervisor, evidence)
}

// ouiHypervisor maps a MAC prefix onto the vocabulary. A configured prefix
// whose hypervisor name is invalid still stands as a virtual signal: the
// vendor assignment is the evidence, the name is the tunable.
func (r *run) ouiHypervisor(oui string) (string, bool) {
	for _, m := range r.cfg.VirtualOUI {
		if m.Prefix != oui {
			continue
		}
		name, valid := normalizeHypervisor(m.Hypervisor)
		if !valid {
			r.notes = append(r.notes, fmt.Sprintf(
				"keywords.yaml maps OUI %s to %q, which is not in the hypervisor vocabulary; the OUI is recorded as an anonymous VM signal",
				oui, m.Hypervisor))
			return "", true
		}
		return name, true
	}
	return "", false
}

// readExec runs the tier-3 helper when the file tiers could not answer.
func (r *run) readExec(needed bool, whyNot string) {
	if !needed {
		r.sources = append(r.sources, source{
			Source:  srcExec,
			Outcome: outcomeNotAttempted,
			Detail:  strptr("not attempted: " + whyNot),
		})
		return
	}
	r.exec.attempted = true

	if r.ctx.Exec == nil {
		r.exec.failed = true
		r.sources = append(r.sources, source{
			Source:  srcExec,
			Outcome: outcomeFailed,
			Detail:  strptr("no exec runner in the collector context"),
		})
		r.gaps = append(r.gaps, "systemd-detect-virt could not be run: no exec runner")
		return
	}

	if _, err := r.ctx.Exec.LookPath("systemd-detect-virt"); err != nil {
		if errors.Is(err, execx.ErrNotFound) || errors.Is(err, fs.ErrNotExist) {
			r.exec.absent = true
			r.sources = append(r.sources, source{
				Source:  srcExec,
				Outcome: outcomeAbsent,
				Detail:  strptr("systemd-detect-virt is not installed, or not on the exec PATH"),
			})
			return
		}
		r.exec.failed = true
		reason := execReason(err)
		r.sources = append(r.sources, source{
			Source:  srcExec,
			Outcome: outcomeFailed,
			Detail:  &reason,
		})
		r.gaps = append(r.gaps, "systemd-detect-virt could not be resolved: "+reason)
		return
	}

	// Exit 1 is an answer ("no virtualization"), not a failure (§6.13).
	res, err := r.ctx.Exec.RunOpts(r.ctx, "systemd-detect-virt", nil, execx.Opts{AllowExit: []int{1}})
	if err != nil {
		r.exec.failed = true
		reason := execReason(err)
		r.sources = append(r.sources, source{
			Source:  srcExec,
			Outcome: outcomeFailed,
			Detail:  &reason,
		})
		r.gaps = append(r.gaps, "systemd-detect-virt failed: "+reason)
		return
	}

	word := firstLine(string(res.Stdout))
	if word == "" {
		if res.ExitCode == 1 {
			r.exec.none = true
			r.sources = append(r.sources, source{
				Source:  srcExec,
				Outcome: outcomeRead,
				Detail:  strptr("exit status 1 with no output: no virtualization reported"),
			})
			return
		}
		r.sources = append(r.sources, source{
			Source:  srcExec,
			Outcome: outcomeUnparsable,
			Detail:  strptr(fmt.Sprintf("exit status %d with no output", res.ExitCode)),
		})
		r.gaps = append(r.gaps, "systemd-detect-virt printed no technology name")
		return
	}

	r.sources = append(r.sources, source{
		Source:  srcExec,
		Outcome: outcomeRead,
		Value:   &word,
	})

	key := strings.ToLower(word)
	switch {
	case key == "none":
		r.exec.none = true
	case isHypervisor(key):
		r.exec.name = key
		r.addVirtual(tierExec, "systemd-detect-virt reports "+key)
	case isContainer(key):
		r.exec.container = key
		r.notes = append(r.notes, fmt.Sprintf(
			"systemd-detect-virt reports a container (%s); the machine underneath is left to the DMI, /proc and /sys tiers", key))
	default:
		r.exec.unknown = key
		r.notes = append(r.notes, fmt.Sprintf(
			"systemd-detect-virt reported %q, which this collector does not map; it is recorded as evidence only", word))
	}
}

// execNeeded decides whether the helper is worth a call and, when it is not,
// says why in the source entry. Bare metal is conclusive on files alone;
// a named VM needs no arbitration; an explicit conflict gains nothing from a
// fourth opinion.
func (r *run) execNeeded(pre decision) (bool, string) {
	switch {
	case pre.typ == typeVM && pre.hypervisor == hvUnknown:
		return true, ""
	case pre.typ == typeUnknown && !pre.conflict:
		return true, ""
	case pre.typ == typeUnknown && pre.conflict:
		return false, "the file sources disagree, and an exec answer would not say which of them is wrong"
	case pre.typ == typeVM:
		return false, "the file sources already named the hypervisor"
	default:
		return false, "the file sources are conclusive"
	}
}

// decision is the synthesized verdict, before it is shaped into JSON.
type decision struct {
	typ        string
	hypervisor string // "" means null (bare metal only)
	platform   *string
	confidence string
	conflict   bool
	notes      []string
}

// judge synthesizes the verdict from whatever has been gathered. It is called
// twice: once on files only, to decide whether exec is needed, and once for
// the answer.
func (r *run) judge() decision {
	virtual := len(r.tiers) > 0
	physical := r.physicalVendor != ""
	execVM := r.exec.name != ""

	// Two disagreements are findings, not something to average away.
	physicalVsVirtual := physical && (virtual || execVM)
	execNoneVsVirtual := r.exec.none && virtual
	conflict := physicalVsVirtual || execNoneVsVirtual

	// Bare metal needs all three corroborating negatives, and no unread source
	// that could be hiding a VM signal (SPECS.md §6.13).
	baremetal := physical && r.flagKnown && !r.flagPresent &&
		!virtual && !execVM && !r.sysfsUnread && !r.dmiUnread

	var typ string
	switch {
	case conflict:
		typ = typeUnknown
	case virtual || execVM:
		typ = typeVM
	case baremetal:
		typ = typeBaremetal
	default:
		typ = typeUnknown
	}

	var notes []string
	switch {
	case physicalVsVirtual:
		notes = append(notes, fmt.Sprintf(
			"sources disagree: DMI identifies hardware vendor %s (%s) while %s indicates virtualization; the conflict is the finding, so the type is unknown",
			r.physicalVendor, r.physicalEvidence, r.virtualSummary()))
	case execNoneVsVirtual:
		notes = append(notes, fmt.Sprintf(
			"sources disagree: systemd-detect-virt reports no virtualization while %s does; the type is unknown",
			r.virtualSummary()))
	}

	var platform *string
	switch len(r.platforms) {
	case 1:
		for name := range r.platforms {
			p := name
			platform = &p
		}
	case 0:
	default:
		names := sortedKeys(r.platforms)
		notes = append(notes, fmt.Sprintf(
			"several platform markers matched (%s); the platform is left null", strings.Join(names, ", ")))
	}

	hypervisor := ""
	if typ != typeBaremetal {
		hypervisor = r.resolveHypervisor(&notes)
	}

	return decision{
		typ:        typ,
		hypervisor: hypervisor,
		platform:   platform,
		confidence: r.confidence(typ, virtual),
		conflict:   conflict,
		notes:      notes,
	}
}

// resolveHypervisor names the hypervisor when one tier really does. A QEMU
// fingerprint is deliberately not a name: KVM guests share it, and the spec
// sends that gap to "unknown plus note", never to a guess (§6.13).
func (r *run) resolveHypervisor(notes *[]string) string {
	names := sortedKeys(r.names)
	if r.exec.name != "" {
		if len(names) == 0 {
			return r.exec.name
		}
		if len(names) == 1 && names[0] == r.exec.name {
			return r.exec.name
		}
		*notes = append(*notes, fmt.Sprintf(
			"sources disagree on the hypervisor: the file sources say %s while systemd-detect-virt says %s; the hypervisor is left unknown",
			strings.Join(names, ", "), r.exec.name))
		return hvUnknown
	}

	switch len(names) {
	case 1:
		return names[0]
	case 0:
		if r.qemuHint {
			*notes = append(*notes, r.qemuNote())
		}
		return hvUnknown
	default:
		*notes = append(*notes, fmt.Sprintf(
			"sources disagree on the hypervisor: the file sources say %s; the hypervisor is left unknown",
			strings.Join(names, ", ")))
		return hvUnknown
	}
}

// qemuNote explains the one gap the spec allows this collector to leave: the
// file sources cannot separate KVM from plain QEMU emulation without tier 3.
func (r *run) qemuNote() string {
	why := "systemd-detect-virt was not consulted"
	switch {
	case r.exec.absent:
		why = "systemd-detect-virt is not installed"
	case r.exec.failed:
		why = "systemd-detect-virt did not answer"
	case r.exec.container != "":
		why = fmt.Sprintf("systemd-detect-virt only names the container (%s) and cannot see the VM underneath", r.exec.container)
	case r.exec.unknown != "":
		why = fmt.Sprintf("systemd-detect-virt reported %q, which this collector does not map", r.exec.unknown)
	case r.exec.none:
		why = "systemd-detect-virt reports no virtualization"
	case r.exec.attempted:
		why = "systemd-detect-virt did not name the hypervisor"
	}
	return fmt.Sprintf(
		"the file sources identify QEMU (%s), but KVM and plain QEMU emulation share that fingerprint; with %s, the hypervisor stays unknown",
		r.qemuEvidence, why)
}

// confidence grades the verdict. The flag alone is the one single signal the
// spec calls low: it proves virtualization without naming anything, and it is
// the degraded case of a host whose /sys is out of reach.
func (r *run) confidence(typ string, virtual bool) string {
	switch typ {
	case typeBaremetal:
		return confHigh
	case typeVM:
		if r.exec.name != "" || len(r.tiers) >= 2 {
			return confHigh
		}
		if len(r.tiers) == 1 && r.tiers[tierProc] {
			return confLow
		}
		return confMedium
	default:
		if r.physicalVendor != "" || virtual || r.exec.name != "" {
			return confLow
		}
		return confNone
	}
}

// addVirtual records one independent virtualization signal. The tier is what
// confidence counts; the evidence sentence is what a conflict note shows.
func (r *run) addVirtual(tier, evidence string) {
	r.tiers[tier] = true
	for _, e := range r.evidence {
		if e == evidence {
			return
		}
	}
	r.evidence = append(r.evidence, evidence)
}

// recordName keeps a confident hypervisor name. QEMU is not confident: it is a
// fingerprint shared by KVM, so it becomes a hint for the note, not a name.
func (r *run) recordName(name, evidence string) {
	if name == hvQEMU {
		if !r.qemuHint {
			r.qemuHint = true
			r.qemuEvidence = evidence
		}
		return
	}
	if _, seen := r.names[name]; !seen {
		r.names[name] = evidence
	}
}

// virtualSummary renders the evidence for a conflict note, capped so one long
// NIC list cannot bury the sentence (notes are context, not data).
func (r *run) virtualSummary() string {
	const max = 4
	if len(r.evidence) <= max {
		return strings.Join(r.evidence, ", ")
	}
	return strings.Join(r.evidence[:max], ", ") +
		fmt.Sprintf(" and %d more signal(s)", len(r.evidence)-max)
}

// addSource appends one answered source.
func (r *run) addSource(sourceName, path, outcome string, value, detail *string) {
	p := path
	r.sources = append(r.sources, source{
		Source:  sourceName,
		Path:    &p,
		Outcome: outcome,
		Value:   value,
		Detail:  detail,
	})
}

// addErrSource records a source that could not be read. Absence is an answer;
// anything else is a gap when the source is critical to a bare-metal claim.
func (r *run) addErrSource(sourceName, path string, err error, critical bool) {
	out := outcomeOf(err)
	p := path
	r.sources = append(r.sources, source{
		Source:  sourceName,
		Path:    &p,
		Outcome: out,
		Detail:  detailOf(err),
	})
	if !critical || out == outcomeAbsent {
		return
	}
	if sourceName == srcSysfs {
		r.sysfsUnread = true
	}
	r.gaps = append(r.gaps, fmt.Sprintf("%s could not be read (%s)", path, out))
}

// addBudgetSource records a listing our own cap stopped. That is a gap for the
// same reason a read error is: the source did not finish answering, and the
// sentence names the limit as ours (AGENTS.md rule 8).
func (r *run) addBudgetSource(sourceName, path, detail string) {
	p := path
	r.sources = append(r.sources, source{
		Source:  sourceName,
		Path:    &p,
		Outcome: outcomeFailed,
		Detail:  &detail,
	})
	if sourceName == srcSysfs {
		r.sysfsUnread = true
	}
	r.gaps = append(r.gaps, path+": "+detail)
}

// matchAll matches every needle against the DMI values and renders the
// evidence ("sys_vendor=\"Dell Inc.\""). Substring matching is case
// insensitive, which is why keywords.yaml says so.
func matchAll(needles []string, values []dmiValue) (string, bool) {
	var parts []string
	seen := map[int]bool{}
	for _, needle := range needles {
		found := -1
		lowerNeedle := strings.ToLower(needle)
		for i, v := range values {
			if strings.Contains(strings.ToLower(v.value), lowerNeedle) {
				found = i
				break
			}
		}
		if found < 0 {
			return "", false
		}
		if !seen[found] {
			seen[found] = true
			parts = append(parts, fmt.Sprintf("%s=%q", values[found].field, values[found].value))
		}
	}
	return strings.Join(parts, ", "), true
}

// scanHypervisorFlag looks for the architecture-dependent flag key and the
// hypervisor token. lineFound distinguishes "the kernel said no" from "the
// kernel never spoke": the first is evidence, the second is a gap.
func scanHypervisorFlag(raw []byte) (present, lineFound bool) {
	for _, line := range strings.Split(string(raw), "\n") {
		key, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "flags", "Features", "features":
		default:
			continue
		}
		lineFound = true
		for _, flag := range strings.Fields(rest) {
			if flag == "hypervisor" {
				return true, true
			}
		}
	}
	return false, lineFound
}

// parseOUI validates a 48-bit MAC and returns its first three octets. Only
// that prefix ever leaves the collector.
func parseOUI(raw string) (string, bool) {
	mac := strings.ToLower(strings.TrimSpace(raw))
	if len(mac) != 17 {
		return "", false
	}
	for i := 0; i < len(mac); i++ {
		if i%3 == 2 {
			if mac[i] != ':' {
				return "", false
			}
			continue
		}
		if !isHex(mac[i]) {
			return "", false
		}
	}
	return mac[:8], true
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// cleanText folds a kernel text file into one JSON-safe line. DMI strings are
// single-line ASCII; anything else is anomaly enough to collapse rather than
// smuggle a newline into the envelope.
func cleanText(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	return strings.Join(strings.Fields(s), " ")
}

// outcomeOf maps an error onto the closed outcome vocabulary.
func outcomeOf(err error) string {
	switch {
	case err == nil:
		return outcomeRead
	case errors.Is(err, fs.ErrNotExist):
		return outcomeAbsent
	case errors.Is(err, fs.ErrPermission):
		return outcomeDenied
	default:
		return outcomeFailed
	}
}

// detailOf is the cause alone, without the path the source entry already
// carries.
func detailOf(err error) *string {
	s := errReason(err)
	if errors.Is(err, fs.ErrNotExist) {
		s = "does not exist"
	}
	if errors.Is(err, fs.ErrPermission) {
		s = "permission denied"
	}
	return &s
}

// errReason is the cause an error carries, without its path. A deadline is
// named as a deadline: "signal: killed" would blame the host for our timeout.
func errReason(err error) string {
	if err == nil {
		return ""
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

// execReason strips the resolved binary path from an exec failure: data must
// not carry host paths that vary per run (AGENTS.md rule 5), and the operator
// already knows which helper ran. A deadline stays a deadline.
func execReason(err error) string {
	if err == nil {
		return ""
	}
	var exit *execx.ExitError
	if errors.As(err, &exit) {
		return fmt.Sprintf("exit status %d", exit.Code)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "deadline exceeded"
	}
	msg := err.Error()
	// execx and os/exec both prefix the cause with "<bin>: ".
	if i := strings.LastIndex(msg, ": "); i >= 0 {
		msg = msg[i+2:]
	}
	return msg
}

// firstLine keeps the first non-empty line of a helper's output: the spec
// asks for one word, but a wrapper script may add a newline.
func firstLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			return line
		}
	}
	return ""
}

// normalizeHypervisor maps a configured or kernel word onto the closed
// vocabulary.
func normalizeHypervisor(s string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case hvKVM:
		return hvKVM, true
	case hvQEMU:
		return hvQEMU, true
	case hvXen:
		return hvXen, true
	case hvVMware:
		return hvVMware, true
	case hvMicrosoft:
		return hvMicrosoft, true
	case hvOracle:
		return hvOracle, true
	case hvBhyve:
		return hvBhyve, true
	case hvParallels:
		return hvParallels, true
	default:
		return "", false
	}
}

func isHypervisor(word string) bool {
	_, ok := normalizeHypervisor(word)
	return ok
}

// isContainer lists the words systemd-detect-virt uses for containers. They
// are evidence about the audit's environment, never about the machine under
// it (SPECS.md §5, §6.13).
func isContainer(word string) bool {
	switch word {
	case "docker", "lxc", "lxc-libvirt", "openvz", "podman", "rkt",
		"systemd-nspawn", "wsl", "proot", "pouch":
		return true
	default:
		return false
	}
}

func validPlatform(p string) bool {
	switch p {
	case platformEC2, platformGCE, platformAzure, platformOpenStk:
		return true
	default:
		return false
	}
}

// sortedKeys is the deterministic way out of a map (SPECS.md §1.6).
func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// sortSources orders sources[] by (source, path). The exec entry has no path
// and sorts first within its family; there is at most one.
func sortSources(sources []source) {
	sort.SliceStable(sources, func(i, j int) bool {
		if sources[i].Source != sources[j].Source {
			return sources[i].Source < sources[j].Source
		}
		return pathOf(sources[i]) < pathOf(sources[j])
	})
}

func pathOf(s source) string {
	if s.Path == nil {
		return ""
	}
	return *s.Path
}

func strptr(s string) *string { return &s }
