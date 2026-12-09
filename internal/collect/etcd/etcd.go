// Package etcd reports the etcd member this host declares (SPECS.md §6.26):
// which configuration file is in force, which cluster and member names it
// claims, which endpoints and TLS material it would use, and whether a member's
// data directory says this host holds state.
//
// Three refusals shape the code, and each one is a different kind of honesty:
//
//   - The store is out. /var/lib/etcd/member/snap/db is a bbolt file inside a
//     Raft journal, and §6.22 already refused it by name. What is published is
//     the *shape* of the directory — the backend's size, the WAL and snapshot
//     counts — because "this member has no snapshot" is a fact and a bbolt
//     parser would be a wrong-positive machine (AGENTS.md rule 7).
//   - The flags are out. A unit's ExecStart is not read (§6.1), and that is the
//     whole Debian and Ubuntu story: etcd-server ships *no* configuration file,
//     so `evidence[]` plus a note is the answer. Never "no etcd here" — the
//     host runs it, and the declaration is argv.
//   - The Kubernetes control plane is not this collector's. A kubeadm etcd is a
//     static pod whose declaration is /etc/kubernetes/manifests/etcd.yaml, an
//     artefact of the `cluster` candidate (§12). It is detected and published
//     `not_parsed`, because a control-plane host must not read as "no etcd",
//     and it is never parsed, because one fact has one owner (§6.25's line for
//     §6.20's credentials).
//
// Every value here is `declared`, never `effective`: etcd refuses to start when
// a flag and its environment variable are both set (`CHANGELOG-3.4`, "exit on
// shadowed environment variables"), so a declared environment file is coherent
// unless the unit passes the same flag — which is exactly what a body cannot
// see.
package etcd

import (
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/fsx"
	"github.com/athoune/perquisition/internal/outcomes"
)

// The published outcome vocabulary, reused from §6.22 and §6.25.
const (
	outcomeRead       = outcomes.Read
	outcomeAbsent     = outcomes.Absent
	outcomeDenied     = outcomes.Denied
	outcomeUnparsable = outcomes.Unparsable
	outcomeFailed     = outcomes.Failed
	outcomePresent    = "present"
	outcomeNotParsed  = "not_parsed"
)

// The two instance kinds and their formats.
const (
	kindPackaged  = "packaged"
	kindStaticPod = "static_pod"

	formatEnv  = "env"
	formatYAML = "yaml"
	formatK8s  = "kubernetes"
)

// The role vocabulary. `proxy` defaults to "off", which is a documented default
// and not an invention — it is the one etcd default that does not depend on the
// daemon's working directory.
const (
	roleMember  = "member"
	roleProxy   = "proxy"
	roleUnknown = "unknown"
)

// sourceEtcd labels every ladder row: one engine, so the label repeats, but a
// §6.22-shaped `sources[]` keeps sources sortable and greppable by producer.
const sourceEtcd = "etcd"

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name: "etcd",
		Summary: "etcd member declaration: cluster, endpoints and TLS paths, " +
			"data-directory state; the Kubernetes static pod is detected, not parsed",
		// Every read goes through ctx.Root, so an image answers it completely.
		RuntimeOnly: false,
		// A 0640 root:etcd env file and a 0700 data directory are the common
		// case; the refusal is a `partial` naming the path, never a skip.
		Privileged: true,
		// Declaration only: nothing joins on it inside the probe.
		Priority: 50,
	}
}

// data is the collector's answer. Every list is non-nil and sorted.
type data struct {
	Instances []instance    `json:"instances"`
	Sources   []sourceRow   `json:"sources"`
	Evidence  []evidenceRow `json:"evidence"`
}

// instance is one declaration file, or the static pod manifest this collector
// refuses to parse. `declared` is a pointer so a `not_parsed` row omits it: the
// omission says "there is no declaration here", where a null would say "we
// looked and it was empty" (§3).
type instance struct {
	ID          string    `json:"id"`
	Kind        string    `json:"kind"`
	Role        string    `json:"role"`
	Format      string    `json:"format"`
	Outcome     string    `json:"outcome"`
	ConfigPaths []string  `json:"config_paths"` // read order
	Declared    *declared `json:"declared,omitempty"`
	Unmapped    []string  `json:"unmapped"`           // names only, never values
	DataDir     *dataDir  `json:"data_dir,omitempty"` // omitted when undeclared
}

// declared is the allowlist of etcd settings this build models. A scalar is a
// pointer because "the file is silent" and "the file says false" are different
// facts; a list is always an array, never null (§3).
type declared struct {
	Name                     *string  `json:"name"`
	DataDir                  *string  `json:"data_dir"`
	ListenClientURLs         []string `json:"listen_client_urls"`
	AdvertiseClientURLs      []string `json:"advertise_client_urls"`
	ListenPeerURLs           []string `json:"listen_peer_urls"`
	InitialAdvertisePeerURLs []string `json:"initial_advertise_peer_urls"`
	InitialCluster           []member `json:"initial_cluster"`
	InitialClusterToken      *string  `json:"initial_cluster_token"`
	InitialClusterState      *string  `json:"initial_cluster_state"`
	ClientCertAuth           *bool    `json:"client_cert_auth"`
	TrustedCAFile            *string  `json:"trusted_ca_file"`
	CertFile                 *string  `json:"cert_file"`
	KeyFile                  *string  `json:"key_file"`
	KeyPresent               *bool    `json:"key_present"`
	PeerClientCertAuth       *bool    `json:"peer_client_cert_auth"`
	PeerTrustedCAFile        *string  `json:"peer_trusted_ca_file"`
	PeerCertFile             *string  `json:"peer_cert_file"`
	PeerKeyFile              *string  `json:"peer_key_file"`
	PeerKeyPresent           *bool    `json:"peer_key_present"`
	QuotaBackendBytes        *int64   `json:"quota_backend_bytes"`
	AutoCompactionMode       *string  `json:"auto_compaction_mode"`
	AutoCompactionRetention  *string  `json:"auto_compaction_retention"`
	SnapshotCount            *int64   `json:"snapshot_count"`
	MaxSnapshots             *int64   `json:"max_snapshots"`
	MaxWALs                  *int64   `json:"max_wals"`
	ListenMetricsURLs        []string `json:"listen_metrics_urls"`
	Proxy                    *string  `json:"proxy"`
}

// member is one `name=peer_url` token of `--initial-cluster`, parsed because the
// daemon refuses the configuration when a token has no `=`.
type member struct {
	Name    string `json:"name"`
	PeerURL string `json:"peer_url"`
}

// dataDir is the shape of a member directory. The counts are pointers: null is
// "this directory does not exist, or we could not list it", and 0 is reserved
// for a directory we listed and found empty.
type dataDir struct {
	Path        string `json:"path"`
	Present     bool   `json:"present"`
	DBPresent   bool   `json:"db_present"`
	DBBytes     *int64 `json:"db_bytes"`
	WALSegments *int   `json:"wal_segments"`
	Snapshots   *int   `json:"snapshots"`
	Truncated   bool   `json:"truncated"` // our listing cap, not the host's
}

// sourceRow is one ladder path and what came of it.
type sourceRow struct {
	Source  string `json:"source"`
	Path    string `json:"path"`
	Outcome string `json:"outcome"`
	Detail  string `json:"detail,omitempty"`
}

// evidenceRow is what proves etcd is installed when no file declares it. It is
// deliberately not a `data_dir` block: a directory we guessed is not a member's
// data directory.
type evidenceRow struct {
	Kind    string `json:"kind"` // binary|data_dir
	Path    string `json:"path"`
	Outcome string `json:"outcome"` // present|absent|denied
}

// scan carries one collection.
type scan struct {
	ctx  *engine.Context
	root *fsx.Root

	instances []instance
	sources   []sourceRow
	evidence  []evidenceRow

	// Degrades, each with its reason: the first in spec order carries the
	// status code, the rest become notes (§1.3).
	denied           []string
	failed           []string
	unparsable       []string
	unparsableReason []string
	budget           []string
	// incomplete is a fact the files cannot decide (a relative data_dir, a
	// wal-dir this build does not model). It is not a budget: nothing was cut.
	incomplete []string
	multiFile  bool
	staticPod  bool
}

func (c *collector) Collect(ctx *engine.Context) *engine.Result {
	s := &scan{ctx: ctx, root: ctx.Root}
	s.run()

	if len(s.instances) == 0 && len(s.evidence) == 0 {
		return engine.Skippedf(engine.CodeNotFound,
			"no etcd on this host (checked %s)",
			strings.Join(s.ctx.Config.Etcd.Config, ", "))
	}
	return s.result()
}

func (s *scan) run() {
	s.scanLadder()
	s.scanStaticPods()
	s.scanEvidence()
	s.sortAll()
}

// scanLadder reads every configured path. An absent entry stays in `sources[]`:
// "nothing here" and "I did not look" must remain two findings.
func (s *scan) scanLadder() {
	cfg := s.ctx.Config.Etcd
	declaredFiles := 0

	for _, path := range cfg.Config {
		raw, truncated, err := s.root.ReadFileLimited(path, cfg.Budget.MaxConfigBytes)
		if err != nil {
			switch {
			case errors.Is(err, fs.ErrNotExist):
				s.addSource(path, outcomeAbsent, "")
			case errors.Is(err, fs.ErrPermission):
				s.addSource(path, outcomeDenied, "")
				s.denied = append(s.denied, path)
				s.instances = append(s.instances, instance{
					ID:          kindPackaged + ":" + path,
					Kind:        kindPackaged,
					Role:        roleUnknown,
					Format:      formatFor(path),
					Outcome:     outcomeDenied,
					ConfigPaths: []string{path},
					Unmapped:    []string{},
				})
			default:
				s.addSource(path, outcomeFailed, err.Error())
				s.failed = append(s.failed, path)
			}
			continue
		}
		if truncated {
			// Half a declaration reads like the whole one, and etcd would
			// refuse a file this build only half saw: not parsed, our cap named.
			s.addSource(path, outcomeFailed, "cut by our size cap")
			s.budget = append(s.budget, fmt.Sprintf(
				"%s exceeded our %d-byte read cap and was not parsed", path, cfg.Budget.MaxConfigBytes))
			s.instances = append(s.instances, instance{
				ID:          kindPackaged + ":" + path,
				Kind:        kindPackaged,
				Role:        roleUnknown,
				Format:      formatFor(path),
				Outcome:     outcomeUnparsable,
				ConfigPaths: []string{path},
				Unmapped:    []string{},
			})
			declaredFiles++
			continue
		}

		declaredFiles++
		inst, detail := s.parseFile(path, raw)
		s.addSource(path, inst.Outcome, detail)
		if detail != "" {
			s.unparsable = append(s.unparsable, path)
			s.unparsableReason = append(s.unparsableReason, path+": "+detail)
		}
		s.instances = append(s.instances, inst)
	}
	s.multiFile = declaredFiles > 1
}

// scanStaticPods detects the Kubernetes control plane and refuses to parse it.
// One `stat` buys the difference between "this host is a control plane, and
// that artefact has another owner" and "there is no etcd here".
func (s *scan) scanStaticPods() {
	for _, path := range s.ctx.Config.Etcd.Evidence.StaticPods {
		info, err := s.root.Stat(path)
		if err != nil || info.IsDir() {
			continue
		}
		s.staticPod = true
		s.instances = append(s.instances, instance{
			ID:   kindStaticPod + ":" + path,
			Kind: kindStaticPod,
			// Nothing in a manifest this build refuses to parse says whether
			// the member is a proxy; `member` would be the one guess the row
			// exists to avoid (§6.26: a role is published only when read).
			Role:        roleUnknown,
			Format:      formatK8s,
			Outcome:     outcomeNotParsed,
			ConfigPaths: []string{path},
			Unmapped:    []string{},
		})
	}
}

// scanEvidence stats what proves etcd is installed. The conventional data
// directories are published only when no instance declared one: one directory
// must not be described twice, once as a guess and once as a fact.
func (s *scan) scanEvidence() {
	cfg := s.ctx.Config.Etcd

	for _, path := range cfg.Evidence.Binaries {
		if row, ok := s.statEvidence("binary", path); ok {
			s.evidence = append(s.evidence, row)
		}
	}
	if s.anyDataDirDeclared() {
		return
	}
	for _, path := range cfg.Evidence.DataDirs {
		if row, ok := s.statEvidence("data_dir", path); ok {
			s.evidence = append(s.evidence, row)
		}
	}
}

// statEvidence publishes only a path that is there or refused: an absent
// conventional path is not evidence of anything, and a `data_dir` row for it
// would make the list a list of guesses.
func (s *scan) statEvidence(kind, path string) (evidenceRow, bool) {
	_, err := s.root.Stat(path)
	switch {
	case err == nil:
		return evidenceRow{Kind: kind, Path: path, Outcome: outcomePresent}, true
	case errors.Is(err, fs.ErrPermission):
		s.denied = append(s.denied, path)
		return evidenceRow{Kind: kind, Path: path, Outcome: outcomeDenied}, true
	default:
		return evidenceRow{}, false
	}
}

func (s *scan) anyDataDirDeclared() bool {
	for _, inst := range s.instances {
		if inst.Declared != nil && inst.Declared.DataDir != nil {
			return true
		}
	}
	return false
}

func (s *scan) addSource(path, outcome, detail string) {
	s.sources = append(s.sources, sourceRow{
		Source:  sourceEtcd,
		Path:    path,
		Outcome: outcome,
		Detail:  detail,
	})
}

// result assembles the status: the first degrade in the spec's order carries
// the code, every other reason is a note, so a partial says everything that is
// missing rather than only the first thing (§1.3).
func (s *scan) result() *engine.Result {
	out := data{
		Instances: s.instances,
		Sources:   s.sources,
		Evidence:  s.evidence,
	}
	if out.Instances == nil {
		out.Instances = []instance{}
	}
	if out.Sources == nil {
		out.Sources = []sourceRow{}
	}
	if out.Evidence == nil {
		out.Evidence = []evidenceRow{}
	}

	var res *engine.Result
	switch {
	case len(s.denied) > 0:
		res = engine.Partialf(engine.CodePermission, out,
			"%d etcd path(s) refused; those declarations and facts are missing (see sources[] and evidence[])",
			len(s.denied))
	case len(s.budget) > 0:
		res = engine.Partial(engine.CodeBudget, s.budget[0], out)
	case len(s.unparsable) > 0:
		res = engine.Partialf(engine.CodeParseFailed, out,
			"%d etcd declaration(s) could not be parsed; nothing from them is published (see sources[])",
			len(s.unparsable))
	case len(s.incomplete) > 0:
		res = engine.Partial(engine.CodeIncomplete, s.incomplete[0], out)
	case len(s.failed) > 0:
		res = engine.Partialf(engine.CodeIncomplete, out,
			"%d etcd path(s) could not be read (see sources[])", len(s.failed))
	case s.multiFile:
		res = engine.Partial(engine.CodeIncomplete,
			"more than one etcd declaration file exists: which one the unit passes is ExecStart, which §6.1 refuses", out)
	case s.staticPod:
		res = engine.Partial(engine.CodeNotImplemented,
			"a Kubernetes static pod manifest declares etcd here; that artefact belongs to the `cluster` collector (§12) and is not parsed by this one", out)
	default:
		res = engine.OK(out)
		if len(s.evidence) > 0 && len(s.instances) == 0 {
			// The host runs etcd and no file declares it. That is our limit,
			// not a property of the host (AGENTS.md rule 8), and it says so.
			res = res.WithNote("etcd is installed and no configuration file declares it: " +
				"the packaging passes flags in ExecStart, which §6.1 refuses to read; " +
				"evidence[] names what is here, and nothing is inferred from it")
		}
	}

	for _, path := range s.denied {
		res = res.WithNotePath("could not be read", path)
	}
	for _, path := range s.failed {
		res = res.WithNotePath("could not be read", path)
	}
	for _, msg := range s.budget[min(1, len(s.budget)):] {
		res = res.WithNote(msg)
	}
	for _, msg := range s.incomplete {
		res = res.WithNote(msg)
	}
	for _, msg := range s.unparsableReason {
		res = res.WithNote("read but not understood; not published: " + msg)
	}
	if s.multiFile {
		res = res.WithNote("several declaration files exist; the effective one depends on the unit's EnvironmentFile and flags")
	}
	return res
}

// sortAll makes two runs of the same tree agree, on the lists where order is
// not the fact. Instances sort by (kind, id), the ladder by (source, path), and
// evidence by (kind, path).
func (s *scan) sortAll() {
	sort.Slice(s.instances, func(i, j int) bool {
		if s.instances[i].Kind != s.instances[j].Kind {
			return s.instances[i].Kind < s.instances[j].Kind
		}
		return s.instances[i].ID < s.instances[j].ID
	})
	sort.SliceStable(s.sources, func(i, j int) bool {
		if s.sources[i].Source != s.sources[j].Source {
			return s.sources[i].Source < s.sources[j].Source
		}
		return s.sources[i].Path < s.sources[j].Path
	})
	sort.Slice(s.evidence, func(i, j int) bool {
		if s.evidence[i].Kind != s.evidence[j].Kind {
			return s.evidence[i].Kind < s.evidence[j].Kind
		}
		return s.evidence[i].Path < s.evidence[j].Path
	})
	// List keys inside a declaration: sorted, because etcd's order is not
	// semantic for them.
	for i := range s.instances {
		if d := s.instances[i].Declared; d != nil {
			sort.Strings(d.ListenClientURLs)
			sort.Strings(d.AdvertiseClientURLs)
			sort.Strings(d.ListenPeerURLs)
			sort.Strings(d.InitialAdvertisePeerURLs)
			sort.Strings(d.ListenMetricsURLs)
			sort.Strings(s.instances[i].Unmapped)
		}
	}
}

// formatFor picks the reader from the file name: the shipped sample is
// etcd.conf.yml, and every other ladder entry is an EnvironmentFile.
func formatFor(path string) string {
	switch {
	case strings.HasSuffix(path, ".yml"), strings.HasSuffix(path, ".yaml"):
		return formatYAML
	default:
		return formatEnv
	}
}
