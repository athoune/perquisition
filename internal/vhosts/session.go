package vhosts

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/athoune/perquisition/internal/config"
	"github.com/athoune/perquisition/internal/engine"
)

// Outcome is SPECS.md §6.13's closed vocabulary, reused verbatim so Phase 2
// branches on one list of words and not six. Every path a parser consults
// answers with exactly one of them: "absent" (this root has no such declaration)
// and "denied" (we were refused) are different findings, and reporting either as
// the other is the guess §1.3 exists to prevent.
type Outcome string

// The closed outcome vocabulary.
const (
	OutcomeRead         Outcome = "read"
	OutcomeAbsent       Outcome = "absent"
	OutcomeDenied       Outcome = "denied"
	OutcomeUnparsable   Outcome = "unparsable"
	OutcomeNotAttempted Outcome = "not_attempted"
	OutcomeFailed       Outcome = "failed"
)

// Source is one row of sources[]: every path consulted, with how it answered.
type Source struct {
	Source  string  `json:"source"`
	Path    string  `json:"path"`
	Outcome Outcome `json:"outcome"`
	Detail  *string `json:"detail"`
}

// OutcomeOf maps a filesystem error onto the closed vocabulary. It is the only
// place that translation happens, so two parsers cannot disagree about what a
// permission error means.
func OutcomeOf(err error) Outcome {
	switch {
	case err == nil:
		return OutcomeRead
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
		return OutcomeAbsent
	case errors.Is(err, fs.ErrPermission):
		return OutcomeDenied
	default:
		return OutcomeFailed
	}
}

// rank orders outcomes by severity, for the one question a Server row asks:
// what is the least successful answer among the files this instance read?
// "absent" ranks lowest because a ladder tries several packagings in order and
// the ones that are not there are a normal answer, not a gap.
func (o Outcome) rank() int {
	switch o {
	case OutcomeFailed:
		return 5
	case OutcomeDenied:
		return 4
	case OutcomeUnparsable:
		return 3
	case OutcomeNotAttempted:
		return 2
	case OutcomeRead:
		return 1
	default: // absent, and anything a future engine invents
		return 0
	}
}

// Budgets is keywords.vhosts, the numbers every engine shares. A nil config
// yields zeros, and a zero budget means nothing is ever consulted: the session
// then reports OutcomeNotAttempted for every configured path, which is the
// honest word for "we did not look" (§6.13).
type Budgets struct {
	MaxFilesPerInstance int
	MaxBytesPerFile     int64
	MaxIncludeDepth     int
	MaxDeclarations     int
	MaxGlobMatches      int
}

// Positive reports whether this context carries a usable budget. Without one
// the session reads nothing and says so, rather than reading unbounded (§1.4).
func (b Budgets) Positive() bool {
	return b.MaxFilesPerInstance > 0 && b.MaxBytesPerFile > 0 &&
		b.MaxIncludeDepth > 0 && b.MaxDeclarations > 0 && b.MaxGlobMatches > 0
}

// BudgetsFrom reads the shared budgets out of the context's keywords.yaml.
func BudgetsFrom(ctx *engine.Context) Budgets {
	if ctx == nil || ctx.Config == nil {
		return Budgets{}
	}
	v := ctx.Config.Vhosts
	return Budgets{
		MaxFilesPerInstance: v.MaxFilesPerInstance,
		MaxBytesPerFile:     v.MaxBytesPerFile,
		MaxIncludeDepth:     v.MaxIncludeDepth,
		MaxDeclarations:     v.MaxDeclarations,
		MaxGlobMatches:      v.MaxGlobMatches,
	}
}

// File is one configuration file the session read, split into lines so a parser
// can publish the line number of the declaration it starts on.
type File struct {
	// Path is the path as written, absolute and slash-separated.
	Path string
	// Real is the symlink target, nil when the path is not a link.
	Real *string
	// Lines is the file's content; index i is line i+1.
	Lines []string
}

// Session is what one parser reads through for one host. It owns the budgets,
// the sources[] rows and the declaration cap, so a parser cannot accidentally
// exceed a limit or forget to publish a path it consulted. Nothing outside this
// file reads the audited tree.
type Session struct {
	ctx    *engine.Context
	b      Budgets
	engine Engine
	paths  config.VhostPaths

	scan      Scan
	files     int
	readFiles []string
	decls     int
	cutNoted  bool
	unparsed  map[string]bool
	noteSeen  map[string]bool
}

// NewSession prepares the session one parser answers through.
func NewSession(ctx *engine.Context, e Engine, paths config.VhostPaths) *Session {
	return &Session{
		ctx:      ctx,
		b:        BudgetsFrom(ctx),
		engine:   e,
		paths:    paths,
		scan:     emptyScan(),
		unparsed: map[string]bool{},
		noteSeen: map[string]bool{},
	}
}

// Engine is the engine this session answers for.
func (s *Session) Engine() Engine { return s.engine }

// LoadedPaths is the engine's ladder as configured: the files (or directories)
// the engine actually loads. The returned slice is a copy: a parser must not be
// able to reorder the ladder another parser will read.
func (s *Session) LoadedPaths() []string {
	return append([]string(nil), s.paths.Loaded()...)
}

// DisabledPaths is the packaging's disabled tree, read on purpose: `a2dissite`
// leaves a complete <VirtualHost> in sites-available, and publishing only what
// is included would publish the absence of a declaration somebody wrote.
func (s *Session) DisabledPaths() []string {
	return append([]string(nil), s.paths.Disabled...)
}

// Budgets is the shared budget, for a parser that needs a bound of its own to
// derive from it (a per-vhost rule cap, say).
func (s *Session) Budgets() Budgets { return s.b }

// Read reads one configuration file within the shared budgets and records its
// sources[] row. A file our own byte cut produced is never returned to the
// parser: a fragment cut by our budget is not a line (AGENTS.md rule 8), so the
// row says unparsable and names the number.
func (s *Session) Read(p string) (*File, Outcome) {
	p = path.Clean(p)
	if !s.b.Positive() {
		s.addSource(p, OutcomeNotAttempted, Ptr("no keywords.vhosts budget in this context"))
		return nil, OutcomeNotAttempted
	}
	if s.files >= s.b.MaxFilesPerInstance {
		s.addSource(p, OutcomeNotAttempted, Ptr(fmt.Sprintf("past our file budget (%d per engine, our limit)", s.b.MaxFilesPerInstance)))
		s.noteCut()
		return nil, OutcomeNotAttempted
	}
	s.files++

	data, truncated, err := s.ctx.Root.ReadFileLimited(p, s.b.MaxBytesPerFile)
	if err != nil {
		out := OutcomeOf(err)
		var detail *string
		if errors.Is(err, syscall.EISDIR) {
			out = OutcomeUnparsable
			detail = Ptr("is a directory, not a file")
		}
		s.addSource(p, out, detail)
		return nil, out
	}
	if truncated {
		s.addSource(p, OutcomeUnparsable, Ptr(fmt.Sprintf("truncated at %d bytes (our budget)", s.b.MaxBytesPerFile)))
		s.noteCut()
		return nil, OutcomeUnparsable
	}

	s.addSource(p, OutcomeRead, nil)
	// config_paths is "every file this instance was read from", so only the
	// successful file reads land here: a directory we listed is a consulted
	// path in sources[], not a configuration file.
	// The payload's spelling of a path is root-relative without a leading
	// slash, the same as sources[] and origin.path.
	s.readFiles = append(s.readFiles, relPath(p))
	f := &File{Path: p, Lines: splitLines(data)}
	f.Real = s.realpath(p)
	return f, OutcomeRead
}

// MarkUnparsable downgrades the row of a file that was read and could not be
// understood. Both are true — we saw the bytes, we did not parse them — and the
// outcome a reader needs is the second one: §6.22 makes an unparsable file a
// partial result, and a row saying "read" would hide it.
func (s *Session) MarkUnparsable(f *File, detail string) {
	if f == nil {
		return
	}
	for i := range s.scan.Sources {
		src := &s.scan.Sources[i]
		if src.Path == relPath(f.Path) {
			src.Outcome = OutcomeUnparsable
			src.Detail = Ptr(detail)
			break
		}
	}
	if !s.unparsed[f.Path] {
		s.unparsed[f.Path] = true
		s.Note("unparsable: %s (%s)", relPath(f.Path), detail)
	}
}

// List consults one directory and returns its bounded entries. The directory is
// a consulted source like any other: "I looked and found nothing" and "I did not
// look" are different findings (§1.3).
func (s *Session) List(dir string) ([]fs.DirEntry, Outcome) {
	dir = path.Clean(dir)
	entries, err := s.ctx.Root.ReadDir(dir)
	if err != nil {
		out := OutcomeOf(err)
		s.addSource(dir, out, nil)
		return nil, out
	}
	var detail *string
	if len(entries) > s.b.MaxGlobMatches {
		cut := len(entries) - s.b.MaxGlobMatches
		entries = entries[:s.b.MaxGlobMatches]
		detail = Ptr(fmt.Sprintf("cut at %d entries (our budget)", s.b.MaxGlobMatches))
		s.Note("our directory budget (%d entries) cut %d entrie(s) under %s: the list is a lower bound",
			s.b.MaxGlobMatches, cut, relPath(dir))
	}
	s.addSource(dir, OutcomeRead, detail)
	return entries, OutcomeRead
}

// Glob expands one include pattern, bounded by MaxGlobMatches.
//
// Apache's `Include conf.d/` names a directory and means "everything in it";
// `Include sites-enabled/*` names a pattern. Both are handled, and both are
// recorded: the directory is a consulted source. A pattern with no wildcard and
// no directory is returned as-is, so the caller's Read publishes its absence.
func (s *Session) Glob(pattern string) []string {
	pattern = path.Clean(pattern)
	dir, base := path.Dir(pattern), path.Base(pattern)
	if base == "." || base == "/" || base == ".." {
		return nil
	}

	// A bare directory is an include of its content, which is how apache reads
	// `Include conf/extra/`.
	if !strings.ContainsAny(base, "*?[") {
		if info, err := s.ctx.Root.Stat(pattern); err == nil && info.IsDir() {
			entries, out := s.List(pattern)
			if out != OutcomeRead {
				return nil
			}
			out2 := make([]string, 0, len(entries))
			for _, e := range entries {
				out2 = append(out2, path.Join(pattern, e.Name()))
			}
			return out2
		}
		return []string{pattern}
	}

	entries, out := s.List(dir)
	if out != OutcomeRead {
		return nil
	}
	out2 := make([]string, 0, len(entries))
	for _, e := range entries {
		ok, err := path.Match(base, e.Name())
		if err != nil || !ok {
			continue
		}
		out2 = append(out2, path.Join(dir, e.Name()))
		if len(out2) == s.b.MaxGlobMatches {
			s.Note("our glob budget (%d matches) cut the expansion of %s: the list is a lower bound",
				s.b.MaxGlobMatches, relPath(pattern))
			break
		}
	}
	return out2
}

// Exists is a Stat, used for facts that are a path and not a read: a
// certificate key (`key_present`), a module load file. It records no source row
// — a Stat is not a consultation of a configuration file, and a row for every
// certificate a host references would bury the ones that matter.
func (s *Session) Exists(p string) bool {
	info, err := s.ctx.Root.Stat(p)
	return err == nil && info != nil
}

// IsDir reports whether p is a directory inside the audited root.
func (s *Session) IsDir(p string) bool {
	info, err := s.ctx.Root.Stat(p)
	return err == nil && info.IsDir()
}

// Realpath resolves the final component of p the way a reader would: nil when
// p is not a symlink, otherwise the target, absolute and cleaned with chroot
// semantics.
func (s *Session) Realpath(p string) *string { return s.realpath(p) }

func (s *Session) realpath(p string) *string {
	cur := path.Clean(p)
	info, err := s.ctx.Root.Lstat(cur)
	if err != nil || info.Mode()&fs.ModeSymlink == 0 {
		return nil
	}
	// One hop per iteration, bounded: a link chain longer than this is a loop
	// or an attack, and fsx refuses it too.
	for hop := 0; hop < 8; hop++ {
		target, err := s.ctx.Root.Readlink(cur)
		if err != nil {
			return nil
		}
		if !strings.HasPrefix(target, "/") {
			target = path.Join(path.Dir(cur), target)
		}
		cur = path.Clean(target)
		info, err := s.ctx.Root.Lstat(cur)
		if err != nil || info.Mode()&fs.ModeSymlink == 0 {
			return Ptr(cur)
		}
	}
	return Ptr(cur)
}

// Instance is the one instance name this session publishes under. §6.22 allows
// a unit name or a container id instead of the config root; the first cut reads
// the host's config root only, and a container interior (§6.18) would change
// this line, not the model.
func (s *Session) Instance() string { return DefaultInstance }

// ServerID is `<engine>:<instance>`, the foreign key of virtual_hosts[].
func (s *Session) ServerID() string {
	return string(s.engine) + ":" + s.Instance()
}

// Server builds the server row for this session: the read paths, sorted and
// deduplicated, and the least successful outcome among them. The parser adds
// the layout, which is the one field the model cannot derive.
func (s *Session) Server(layout *string) Server {
	worst := OutcomeRead
	for _, src := range s.scan.Sources {
		if src.Outcome.rank() > worst.rank() {
			worst = src.Outcome
		}
	}
	paths := dedupStrings(sortedCopy(s.readFiles))
	if len(paths) == 0 && worst.rank() <= OutcomeRead.rank() {
		worst = OutcomeAbsent
	}
	return Server{
		ID:          s.ServerID(),
		Engine:      s.engine,
		Instance:    DefaultInstance,
		Layout:      layout,
		ConfigPaths: paths,
		Outcome:     worst,
	}
}

// AddServer publishes the server row. A second row for one instance would
// double every virtual host's foreign key, so it is refused here rather than
// merged later.
func (s *Session) AddServer(sv Server) {
	for _, existing := range s.scan.Servers {
		if existing.ID == sv.ID {
			return
		}
	}
	s.scan.Servers = append(s.scan.Servers, sv)
}

// AddVirtualHost publishes one declaration, within MaxDeclarations. The cut is
// ours and is named as ours (AGENTS.md rule 8); it is applied after a sort, so
// which declarations survive is the same on every run (§1.6).
func (s *Session) AddVirtualHost(vh VirtualHost) {
	if s.decls >= s.b.MaxDeclarations {
		s.noteCut()
		return
	}
	s.decls++
	vh.Server = s.ServerID()
	if vh.Names == nil {
		vh.Names = []Name{}
	}
	if vh.Listen == nil {
		vh.Listen = []Listen{}
	}
	if vh.Backends == nil {
		vh.Backends = []Backend{}
	}
	if vh.Rules == nil {
		vh.Rules = []Rule{}
	}
	s.scan.VirtualHosts = append(s.scan.VirtualHosts, vh)
}

// AddProvider publishes one provider row. Every other engine publishes none,
// and the array stays empty rather than absent (§6.22).
func (s *Session) AddProvider(p Provider) {
	p.Server = s.ServerID()
	if p.Endpoints == nil {
		p.Endpoints = []string{}
	}
	s.scan.Providers = append(s.scan.Providers, p)
}

// Note records one of our own limits, or a published-but-not-evaluated fact.
// Notes are deduplicated, so a parser can call this in a loop.
func (s *Session) Note(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if s.noteSeen[msg] {
		return
	}
	s.noteSeen[msg] = true
	s.scan.Notes = append(s.scan.Notes, msg)
}

// Skeleton is the body of an engine package whose parser is not written yet:
// every configured path is published as not_attempted, so a host whose
// declarations were not read is a named gap and never "no such server here"
// (§6.22: the skeleton answers, it does not abstain).
func (s *Session) Skeleton() {
	for _, p := range s.LoadedPaths() {
		s.addSource(p, OutcomeNotAttempted, Ptr("engine parser not written in this build (SPECS.md §6.22)"))
	}
	for _, p := range s.DisabledPaths() {
		s.addSource(p, OutcomeNotAttempted, Ptr("engine parser not written in this build (SPECS.md §6.22)"))
	}
	// No server row: a servers[] entry for an engine we never looked at would
	// claim a configuration root this build did not verify, and a wrong
	// positive is the one thing the vocabulary exists to avoid (AGENTS.md
	// rule 7). The not_attempted rows are the evidence, and the collector's
	// status names the gap.
	s.Note("%s: parser not written in this build; its declarations are a gap, not an absence", s.engine)
}

// Finish hands the session's answer to the collector.
func (s *Session) Finish() Scan { return Merge(s.scan) }

// Scan is what one engine answered. A parser returns it through
// Session.Finish and never publishes: Merge sorts, deduplicates and recounts,
// so no parser has to know the order another one produces (§1.6).
type Scan struct {
	Servers      []Server
	VirtualHosts []VirtualHost
	Providers    []Provider
	Sources      []Source
	// Notes are our own limits, for the collector to attach to its result:
	// a budget of ours that cut a list must reach the reader named as ours,
	// never as a property of the host (AGENTS.md rule 8).
	Notes []string
}

func emptyScan() Scan {
	return Scan{
		Servers:      []Server{},
		VirtualHosts: []VirtualHost{},
		Providers:    []Provider{},
		Sources:      []Source{},
		Notes:        []string{},
	}
}

// Merge combines engine answers into one publishable Scan: sources sorted by
// (source, path) and deduplicated, servers by (engine, instance), virtual hosts
// by (server, order, origin.path, origin.line), providers by (server, type), and
// every array non-nil. Declarations is recounted from the rows that survived, so
// the count can never disagree with the array it describes.
func Merge(scans ...Scan) Scan {
	out := emptyScan()
	seenSrc := map[string]bool{}
	seenNote := map[string]bool{}

	for _, s := range scans {
		out.Servers = append(out.Servers, s.Servers...)
		out.VirtualHosts = append(out.VirtualHosts, s.VirtualHosts...)
		out.Providers = append(out.Providers, s.Providers...)
		for _, src := range s.Sources {
			key := src.Source + "\x00" + src.Path
			if seenSrc[key] {
				continue
			}
			seenSrc[key] = true
			out.Sources = append(out.Sources, src)
		}
		for _, n := range s.Notes {
			if seenNote[n] {
				continue
			}
			seenNote[n] = true
			out.Notes = append(out.Notes, n)
		}
	}

	sort.Slice(out.Servers, func(i, j int) bool {
		if out.Servers[i].Engine != out.Servers[j].Engine {
			return out.Servers[i].Engine < out.Servers[j].Engine
		}
		return out.Servers[i].Instance < out.Servers[j].Instance
	})

	counts := map[string]int{}
	for i := range out.VirtualHosts {
		vh := &out.VirtualHosts[i]
		vh.Names = SortNames(vh.Names)
		vh.Listen = sortListen(vh.Listen)
		vh.Backends = sortBackends(vh.Backends)
		vh.Rules = sortRules(vh.Rules)
		counts[vh.Server]++
	}
	for i := range out.Servers {
		sv := &out.Servers[i]
		sv.ConfigPaths = dedupStrings(sortedCopy(sv.ConfigPaths))
		sv.Declarations = counts[sv.ID]
	}

	sort.Slice(out.VirtualHosts, func(i, j int) bool {
		a, b := out.VirtualHosts[i], out.VirtualHosts[j]
		if a.Server != b.Server {
			return a.Server < b.Server
		}
		if a.Order != b.Order {
			return a.Order < b.Order
		}
		if a.Origin.Path != b.Origin.Path {
			return a.Origin.Path < b.Origin.Path
		}
		return lineOf(a.Origin) < lineOf(b.Origin)
	})

	sort.Slice(out.Providers, func(i, j int) bool {
		if out.Providers[i].Server != out.Providers[j].Server {
			return out.Providers[i].Server < out.Providers[j].Server
		}
		return out.Providers[i].Type < out.Providers[j].Type
	})

	sort.Slice(out.Sources, func(i, j int) bool {
		if out.Sources[i].Source != out.Sources[j].Source {
			return out.Sources[i].Source < out.Sources[j].Source
		}
		return out.Sources[i].Path < out.Sources[j].Path
	})

	return out
}

// Data is the payload half of a merged Scan: exactly the four arrays §6.22
// publishes, and nothing else. Notes belong to the envelope, where a reader
// sees them next to the status they explain.
func (s Scan) Data() Data {
	return Data{
		Servers:      s.Servers,
		VirtualHosts: s.VirtualHosts,
		Providers:    s.Providers,
		Sources:      s.Sources,
	}
}

// PathsFor returns the ladder one engine reads, out of the keywords block. It
// lives here rather than in config because the engine vocabulary does: config
// knows five YAML blocks, the model knows which block answers for which engine.
func PathsFor(v config.Vhosts, e Engine) config.VhostPaths {
	switch e {
	case EngineNginx:
		return v.Nginx
	case EngineApache:
		return v.Apache
	case EngineHaproxy:
		return v.Haproxy
	case EngineCaddy:
		return v.Caddy
	case EngineTraefik:
		return v.Traefik
	}
	return config.VhostPaths{}
}

// Record adds a sources[] row for a path the session did not read itself: an
// include pattern built from a Define, a directory the parser decided not to
// descend into. A parser that consults something outside Read still names it,
// because a path that never appears reads as unconfigured (§1.3).
func (s *Session) Record(p string, out Outcome, detail string) {
	var d *string
	if detail != "" {
		d = Ptr(detail)
	}
	s.addSource(p, out, d)
}

// addSource records one consulted path, in the payload's spelling: root-relative
// without a leading slash (§6.22 writes "etc/caddy/Caddyfile").
func (s *Session) addSource(p string, out Outcome, detail *string) {
	s.scan.Sources = append(s.scan.Sources, Source{
		Source:  SourceConfig,
		Path:    relPath(p),
		Outcome: out,
		Detail:  detail,
	})
}

// noteCut names our declaration budget as ours, once, and only when it actually
// stopped the session.
func (s *Session) noteCut() {
	if s.cutNoted {
		return
	}
	s.cutNoted = true
	if s.decls >= s.b.MaxDeclarations {
		s.Note("our declaration budget (%d per engine) cut %s's declarations: the list is a lower bound",
			s.b.MaxDeclarations, s.engine)
		return
	}
	s.Note("our file budget (%d per engine) cut %s: the declarations are a lower bound",
		s.b.MaxFilesPerInstance, s.engine)
}

func sortListen(in []Listen) []Listen {
	out := make([]Listen, 0, len(in))
	out = append(out, in...)
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Address != b.Address {
			return a.Address < b.Address
		}
		if portOf(a) != portOf(b) {
			return portOf(a) < portOf(b)
		}
		if a.Proto != b.Proto {
			return a.Proto < b.Proto
		}
		return stringOf(a.Socket) < stringOf(b.Socket)
	})
	return out
}

func sortBackends(in []Backend) []Backend {
	out := make([]Backend, 0, len(in))
	out = append(out, in...)
	for i := range out {
		if out[i].Conditions == nil {
			out[i].Conditions = []string{}
		}
		sort.Strings(out[i].Conditions)
		out[i].Conditions = dedupStrings(out[i].Conditions)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Target != out[j].Target {
			return out[i].Target < out[j].Target
		}
		return strings.Join(out[i].Conditions, "\x00") < strings.Join(out[j].Conditions, "\x00")
	})
	return out
}

func sortRules(in []Rule) []Rule {
	out := make([]Rule, 0, len(in))
	out = append(out, in...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Verbatim < out[j].Verbatim
	})
	return out
}

func portOf(l Listen) int {
	if l.Port == nil {
		return -1
	}
	return *l.Port
}

func lineOf(o Origin) int {
	if o.Line == nil {
		return -1
	}
	return *o.Line
}

func stringOf(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// splitLines turns file content into lines with the trailing newline removed,
// so len(Lines) is the number of lines a human sees in an editor.
func splitLines(data []byte) []string {
	text := strings.TrimSuffix(string(data), "\n")
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}

// relPath is the payload's spelling of a path inside the audited root.
func relPath(p string) string {
	return strings.TrimPrefix(path.Clean(p), "/")
}

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

func dedupStrings(in []string) []string {
	out := in[:0]
	var last string
	for i, v := range in {
		if i > 0 && v == last {
			continue
		}
		last = v
		out = append(out, v)
	}
	return out
}

// ParsePort is the one place a port string becomes a number. It returns nil for
// anything that is not a port, because a listener with no port is a socket or a
// word the engine uses for something else, and 0 would read as a port.
func ParsePort(s string) *int {
	if s == "" {
		return nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 || n > 65535 {
		return nil
	}
	return Ptr(n)
}
