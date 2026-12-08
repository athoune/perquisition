// Package vault reports what this host declares about HashiCorp Vault
// (SPECS.md §6.29): the server's configuration — backend and local path,
// listeners and TLS material, seal type and where its credentials come from —
// and the agent's — which server it talks to and whether it verifies it, which
// auth method, and where the tokens it obtains are written.
//
// One collector, two daemons: `vault server` and `vault agent` share the binary,
// the HCL grammar and the -config flag, and share almost no stanza. The file's
// stanza set says which daemon it configures; a file carrying both is a finding,
// never a guess.
//
// The merge is deliberately not Consul's. Vault documents no load order for
// `-config=<dir>`, so config_paths is sorted and conflicts[] has no winner
// field: a value declared twice with two different values is a finding, and
// which one the daemon would use is not decidable from the files. A singleton
// stanza declared twice (storage, seal, …) is the same finding, because Vault
// refuses to start with two `storage` blocks.
//
// Everything published is a declaration. The seal state, the mount table and the
// audit devices are behind an authenticated API (§1.2, §8); the store is a bbolt
// file §6.22 already refused by name; and `vault audit enable` writes to the
// store, so no file can say whether this server audits anything.
package vault

import (
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/fsx"
	"github.com/athoune/perquisition/internal/hclconf"
)

const sourceVault = "vault"

type collector struct{}

func init() { engine.Register(&collector{}) }

// data is the collector's answer. Both rows are null when no file of that kind
// parsed: classification needs the stanza set, so an unreadable file has no kind
// and lives in sources[] with its refusal instead.
type data struct {
	Server    *serverRow    `json:"server"`
	Agent     *agentRow     `json:"agent"`
	Conflicts []conflict    `json:"conflicts"`
	Sources   []sourceRow   `json:"sources"`
	Evidence  []evidenceRow `json:"evidence"`
}

// serverRow is the merged declaration of `vault server`. One server per host is
// an assumption §6.28 writes down rather than a consequence: a daemon that owns a
// host-wide identity is the §6.25 rule, and Vault refuses two `storage` stanzas.
// Two servers configured on one host therefore collide on the singleton stanzas
// and are published as a conflict — the assumption announcing its own violation,
// where a merged average would hide it.
type serverRow struct {
	ConfigPaths []string    `json:"config_paths"` // sorted: Vault documents no order
	Format      string      `json:"format"`       // hcl|json|mixed
	Declared    *serverDecl `json:"declared"`     // null when nothing modelled was declared
	Unmapped    []string    `json:"unmapped"`     // dotted names, never values
	SecretRefs  []secretRef `json:"secret_refs"`  // the form and the reference
	DataDir     *dataDir    `json:"data_dir,omitempty"`
}

// serverDecl is the allowlist of server settings this build models. A scalar is
// a pointer because "the files never said" and "the files said false" are
// different facts; a list is always an array.
type serverDecl struct {
	ClusterName            *string              `json:"cluster_name"`
	APIAddr                *string              `json:"api_addr"`
	ClusterAddr            *string              `json:"cluster_addr"`
	UI                     *bool                `json:"ui"`
	DisableMlock           *bool                `json:"disable_mlock"`
	DefaultLeaseTTL        *string              `json:"default_lease_ttl"`
	MaxLeaseTTL            *string              `json:"max_lease_ttl"`
	LogLevel               *string              `json:"log_level"`
	LogFormat              *string              `json:"log_format"`
	LogFile                *string              `json:"log_file"`
	PidFile                *string              `json:"pid_file"`
	PluginDirectory        *string              `json:"plugin_directory"`
	PluginDirectoryPresent *bool                `json:"plugin_directory_present"`
	RawStorageEndpoint     *bool                `json:"raw_storage_endpoint"`
	IntrospectionEndpoint  *bool                `json:"introspection_endpoint"`
	AllowAuditLogPrefixing *bool                `json:"allow_audit_log_prefixing"`
	LicensePath            *string              `json:"license_path"`
	LicensePresent         *bool                `json:"license_present"`
	Storage                *storageDecl         `json:"storage"`
	HAStorage              *storageType         `json:"ha_storage"`
	Listeners              []listenerDecl       `json:"listeners"`
	Seal                   *sealDecl            `json:"seal"`
	ServiceRegistration    *serviceRegistration `json:"service_registration"`
}

// storageDecl publishes what says where the data lives. Every other backend
// parameter is named in unmapped[]: `s3` and `mysql` have a dozen, none of them
// a fact about this host, and an unmodelled key is never valued.
type storageDecl struct {
	Type      *string     `json:"type"`
	Path      *string     `json:"path"`
	NodeID    *string     `json:"node_id"`
	RetryJoin []retryJoin `json:"retry_join"`
}

// retryJoin is one raft `retry_join` block. `auto_join` is a go-discover string
// that carries `access_key_id=` and `secret_access_key=` in practice, so it is
// published as its provider and its parameter *names*, never as the string.
type retryJoin struct {
	LeaderAPIAddr    *string  `json:"leader_api_addr"`
	AutoJoinProvider *string  `json:"auto_join_provider"`
	AutoJoinKeys     []string `json:"auto_join_keys"`
	CAFile           *string  `json:"ca_file"`
	ClientCertFile   *string  `json:"client_cert_file"`
	ClientKeyFile    *string  `json:"client_key_file"`
	ClientKeyPresent *bool    `json:"client_key_present"`
}

// storageType is all this build publishes about an HA backend: the type. Its
// parameters are the backend's, and the backend is a remote system.
type storageType struct {
	Type *string `json:"type"`
	Path *string `json:"path"`
}

// listenerDecl is Vault's tcp listener, through the allowlist of §6.28. TLS
// material is a path plus a Stat: a path is a fact, a byte is not, and the audit
// is archived. `tls_disabled` keeps Vault's own polarity (tls_disable = true
// means TLS is off), because renaming it would invert a documented switch.
type listenerDecl struct {
	Type                    *string  `json:"type"`
	Address                 *string  `json:"address"`
	ClusterAddress          *string  `json:"cluster_address"`
	TLSDisabled             *bool    `json:"tls_disabled"`
	TLSMinVersion           *string  `json:"tls_min_version"`
	TLSMaxVersion           *string  `json:"tls_max_version"`
	CertFile                *string  `json:"cert_file"`
	CertPresent             *bool    `json:"cert_present"`
	KeyFile                 *string  `json:"key_file"`
	KeyPresent              *bool    `json:"key_present"`
	ClientCAFile            *string  `json:"client_ca_file"`
	RequireClientCert       *bool    `json:"require_client_cert"`
	DisableClientCerts      *bool    `json:"disable_client_certs"`
	ProxyProtocolBehavior   *string  `json:"proxy_protocol_behavior"`
	XForwardedForAuthorized []string `json:"x_forwarded_for_authorized_addrs"`
	UnauthenticatedMetrics  *bool    `json:"unauthenticated_metrics_access"`
}

// sealDecl is the seal type and the non-secret parameters of that type. A null
// seal in the data means Shamir, which Vault documents as the default when no
// seal is configured: that is the one null this section invents nothing for.
type sealDecl struct {
	Type     *string           `json:"type"`
	Settings map[string]string `json:"settings"`
}

// serviceRegistration is `service_registration "consul"` and friends: the type,
// and the address when the block carries one. The token is a secret by name.
type serviceRegistration struct {
	Type    *string `json:"type"`
	Address *string `json:"address"`
}

// agentRow is the merged declaration of `vault agent`. One row, not one per file:
// the agent composes its -config the way the server does, and two files
// disagreeing about the server address is a conflict row, not two agents.
type agentRow struct {
	ConfigPaths []string       `json:"config_paths"`
	Format      string         `json:"format"`
	Declared    *agentDecl     `json:"declared"`
	AutoAuth    *autoAuthBlock `json:"auto_auth"`
	Templates   []templateDecl `json:"templates"`
	Exec        *execDecl      `json:"exec"`
	Cache       *cacheDecl     `json:"cache"`
	APIProxy    *cacheDecl     `json:"api_proxy"`
	Unmapped    []string       `json:"unmapped"`
	SecretRefs  []secretRef    `json:"secret_refs"`
}

// agentDecl is the allowlist of agent settings this build models. `tls_skip_verify`
// is the one that matters most and is published without a verdict: the judgment
// is the local phase's.
type agentDecl struct {
	Vault                  vaultTarget `json:"vault"`
	ExitAfterAuth          *bool       `json:"exit_after_auth"`
	PidFile                *string     `json:"pid_file"`
	LogLevel               *string     `json:"log_level"`
	LogFormat              *string     `json:"log_format"`
	LogFile                *string     `json:"log_file"`
	DisableKeepAlives      []string    `json:"disable_keep_alives"`
	DisableIdleConnections []string    `json:"disable_idle_connections"`
}

// vaultTarget is the `vault` stanza: the server this agent talks to, and whether
// it verifies it.
type vaultTarget struct {
	Address         *string `json:"address"`
	Namespace       *string `json:"namespace"`
	CACert          *string `json:"ca_cert"`
	CAPath          *string `json:"ca_path"`
	ClientCert      *string `json:"client_cert"`
	ClientKey       *string `json:"client_key"`
	TLSSkipVerify   *bool   `json:"tls_skip_verify"`
	TLSServerName   *string `json:"tls_server_name"`
	RetryNumRetries *int64  `json:"retry_num_retries"`
}

// autoAuthBlock is the method and the sinks. A sink is where a live token lands
// on this disk, so its path and mode are published; the token is in the sink's
// output, which this collector never opens.
type autoAuthBlock struct {
	Methods []authMethod `json:"methods"`
	Sinks   []sinkDecl   `json:"sinks"`
}

// authMethod publishes the type, the mount and the *names* of the config keys:
// `role_id` and `secret_id` are what a method's config holds, and
// `secret_id_file_path` is a reference an operator can act on.
type authMethod struct {
	Type       *string  `json:"type"`
	MountPath  *string  `json:"mount_path"`
	Namespace  *string  `json:"namespace"`
	WrapTTL    *string  `json:"wrap_ttl"`
	ConfigKeys []string `json:"config_keys"`
}

// sinkDecl is one `sink "file"`. `dh_type`/`dh_path` are the wrapped-token
// configuration: a sink with a `wrap_ttl` hands out a wrapping token, which is
// strictly better than a live one.
type sinkDecl struct {
	Type      *string `json:"type"`
	Path      *string `json:"path"`
	Mode      *string `json:"mode"`
	WrapTTL   *string `json:"wrap_ttl"`
	DHType    *string `json:"dh_type"`
	DHPath    *string `json:"dh_path"`
	AADEnvVar *string `json:"aad_env_var"`
}

// templateDecl is one rendered template. The contents are never published: a
// rendered file holds secrets, and the body is arbitrary text in an archived
// audit. `perms: null` carries a note, because an undeclared mode is not the same
// fact as a declared 0600.
type templateDecl struct {
	Source             *string `json:"source"`
	SourcePresent      *bool   `json:"source_present"`
	Inline             bool    `json:"inline"`
	ContentsBytes      *int64  `json:"contents_bytes"`
	Destination        *string `json:"destination"`
	DestinationPresent *bool   `json:"destination_present"`
	Perms              *string `json:"perms"`
}

// execDecl is process-supervisor mode: the program it runs with secrets in its
// environment. The argv is never published — it is arbitrary code and carries
// credentials more often than not, the §6.27 rule for a script check.
type execDecl struct {
	Program   *string `json:"program"`
	ArgsCount *int    `json:"args_count"`
}

// cacheDecl is the cache and API-proxy blocks. `use_auto_auth_token` is the one
// field published: it is what makes the proxy attach the agent's token to every
// request, and its spelling is the file's (`"false"`, `"true"` or `"force"`),
// because Vault's own documentation types it as a string.
type cacheDecl struct {
	UseAutoAuthToken *string `json:"use_auto_auth_token"`
}

// secretRef names sensitive material by where it comes from. `source` is
// `literal`, `env`, `file` or `unknown`, decoded from the seal stanza's
// documented `env://`, `file://` and `string://` indirection; `ref` is the
// variable name or the path, and is null for a literal — which is the finding.
type secretRef struct {
	Key    string  `json:"key"`
	Source string  `json:"source"`
	Ref    *string `json:"ref"`
}

// dataDir is the shape of a local store. Counts are null when the directory is
// not there or refused, and 0 is reserved for a directory we listed and found
// empty: a store we never saw is not an empty one.
type dataDir struct {
	Path            string  `json:"path"`
	Present         bool    `json:"present"`
	VaultDBBytes    *int64  `json:"vault_db_bytes"`
	RaftDBBytes     *int64  `json:"raft_db_bytes"`
	WALPresent      bool    `json:"wal_present"`
	NodeIDPresent   bool    `json:"node_id_present"`
	NodeIDEffective *string `json:"node_id_effective"`
	Entries         *int64  `json:"entries"` // the `file` backend's top-level count
	Truncated       bool    `json:"truncated"`
}

// conflict is one key the files disagree about. There is no winner field: Vault
// documents no order, so a nullable winner would be a field that is always null.
type conflict struct {
	Key   string   `json:"key"`
	Paths []string `json:"paths"`
}

// sourceRow is one ladder entry: a directory or a file, with the kind of the file
// it produced when it produced one.
type sourceRow struct {
	Source  string `json:"source"`
	Path    string `json:"path"`
	Outcome string `json:"outcome"`
	Detail  string `json:"detail,omitempty"`
}

// evidenceRow is what proves Vault is installed when no file declares it.
type evidenceRow struct {
	Kind    string `json:"kind"`
	Path    string `json:"path"`
	Outcome string `json:"outcome"`
}

// fileDecl is one parsed file: its body, its classification and its scalar
// leaves. Scalars are flattened once, at read time, because the merge is a
// comparison between files and re-walking four bodies per key would be the same
// walk four times.
type fileDecl struct {
	Path    string
	Group   string
	Kind    string
	Format  string
	Body    hclconf.Body
	Scalars map[string]string
	Lists   map[string][]string
}

// scan carries one collection.
type scan struct {
	ctx  *engine.Context
	root *fsx.Root

	files   []*fileDecl // parsed, in read order
	seen    map[string]bool
	sources []sourceRow

	conflicts []conflict
	evidence  []evidenceRow

	denied           []string
	budget           []string
	unparsable       []string
	unparsableReason []string
	kindProblems     []string // files whose kind we could not name
	valueNotes       []string // values we refused to coerce

	groups map[string]bool // which ladder entries contributed files

	server *serverRow
	agent  *agentRow
}

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name: "vault",
		Summary: "Vault server and agent declarations: backend and local state, listeners and " +
			"TLS paths, seal type and credential references, and where an agent writes its tokens",
		// File reads only: an image answers it completely.
		RuntimeOnly: false,
		// /etc/vault.d is 0750 root:vault and vault.hcl 0640 on the packaging.
		Privileged: true,
		Priority:   50,
	}
}

func (c *collector) Collect(ctx *engine.Context) *engine.Result {
	s := &scan{
		ctx:    ctx,
		root:   ctx.Root,
		seen:   map[string]bool{},
		groups: map[string]bool{},
	}
	s.run()

	// "Nothing here" is a ladder nobody answered: an absent row from a host
	// without Vault is not an answer.
	ladderTouched := false
	for _, row := range s.sources {
		if row.Outcome != outcomeAbsent {
			ladderTouched = true
		}
	}
	if len(s.files) == 0 && len(s.evidence) == 0 && !ladderTouched {
		return engine.Skippedf(engine.CodeNotFound,
			"no Vault on this host (checked %s)",
			strings.Join(append(append([]string{}, ctx.Config.Vault.ConfigDirs...),
				ctx.Config.Vault.ConfigFiles...), ", "))
	}
	return s.result()
}

func (s *scan) run() {
	s.scanDirs()
	s.scanFiles()
	s.scanEvidence()
	s.build()
	s.sortAll()
}

// scanDirs reads every configured directory. Vault loads every .hcl/.json inside
// one, and documents no order, so nothing here depends on the listing's order —
// the paths are sorted when they are published.
func (s *scan) scanDirs() {
	cfg := s.ctx.Config.Vault
	for _, dir := range cfg.ConfigDirs {
		entries, err := s.root.ReadDir(dir)
		if err != nil {
			s.sourceErr(dir, err)
			continue
		}
		names := []string{}
		for _, e := range entries {
			if e.IsDir() || !s.wanted(e.Name()) {
				continue
			}
			names = append(names, e.Name())
		}
		s.addSource(dir, outcomeRead, fmt.Sprintf("%d file(s)", len(names)))
		for _, name := range names {
			if len(s.files) >= cfg.Budget.MaxConfigFiles {
				s.budget = append(s.budget, fmt.Sprintf(
					"more than %d Vault configuration files; the rest were not read",
					cfg.Budget.MaxConfigFiles))
				return
			}
			s.readFile(dir+"/"+name, dir)
		}
	}
}

// scanFiles reads the single-file conventions. Which one is passed to -config is
// argv, so a host with two of them is a host whose composition we cannot see —
// and the conflict rule, not a precedence, is what says so.
func (s *scan) scanFiles() {
	cfg := s.ctx.Config.Vault
	for _, path := range cfg.ConfigFiles {
		if len(s.files) >= cfg.Budget.MaxConfigFiles {
			s.budget = append(s.budget, fmt.Sprintf(
				"more than %d Vault configuration files; the rest were not read",
				cfg.Budget.MaxConfigFiles))
			return
		}
		s.readFile(path, path)
	}
}

// wanted applies the closed extension list. Vault loads nothing else from a
// directory, so a file outside it is not part of the configuration and is not
// published as a source either.
func (s *scan) wanted(name string) bool {
	for _, ext := range s.ctx.Config.Vault.Extensions {
		if strings.HasSuffix(name, ext) {
			return true
		}
	}
	return false
}

// readFile parses one file and classifies it. Every failure keeps its own
// outcome: refused, cut by our cap, or outside the grammar.
func (s *scan) readFile(path, group string) {
	if s.seen[path] {
		return
	}
	s.seen[path] = true

	cfg := s.ctx.Config.Vault
	raw, truncated, err := s.root.ReadFileLimited(path, cfg.Budget.MaxConfigBytes)
	if err != nil {
		s.sourceErr(path, err)
		return
	}
	if truncated {
		// A declaration cut by our cap can lose a listener or a seal: it is not
		// parsed, and the cap is named as ours (rule 8).
		s.addSource(path, outcomeUnparsable, "cut by our size cap")
		s.unparsable = append(s.unparsable, path)
		msg := fmt.Sprintf("%s exceeded our %d-byte read cap and was not parsed",
			path, cfg.Budget.MaxConfigBytes)
		s.budget = append(s.budget, msg)
		s.unparsableReason = append(s.unparsableReason, msg)
		return
	}

	body, err := hclconf.Parse(path, raw)
	if err != nil {
		s.addSource(path, outcomeUnparsable, err.Error())
		s.unparsable = append(s.unparsable, path)
		s.unparsableReason = append(s.unparsableReason, path+": "+err.Error())
		return
	}

	kind := classify(body)
	scalars, lists := flatten(body)
	detail := kind
	if kind == kindMixed || kind == kindUnknown {
		s.kindProblems = append(s.kindProblems, path+": "+kind)
	}
	s.addSource(path, outcomeRead, detail)
	s.groups[group] = true
	s.files = append(s.files, &fileDecl{
		Path:    path,
		Group:   group,
		Kind:    kind,
		Format:  hclconf.Format(path),
		Body:    body,
		Scalars: scalars,
		Lists:   lists,
	})
}

func (s *scan) sourceErr(path string, err error) {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		s.addSource(path, outcomeAbsent, "")
	case errors.Is(err, fs.ErrPermission):
		s.addSource(path, outcomeDenied, "")
		s.denied = append(s.denied, path)
	default:
		s.addSource(path, outcomeUnparsable, err.Error())
		s.unparsable = append(s.unparsable, path)
		s.unparsableReason = append(s.unparsableReason, path+": "+err.Error())
	}
}

// scanEvidence proves Vault is installed when no file declares it. Same argument
// as §6.26's and §6.27's: a host whose -config is elsewhere must not read as a
// host without Vault.
func (s *scan) scanEvidence() {
	for _, path := range s.ctx.Config.Vault.Evidence.Binaries {
		_, err := s.root.Stat(path)
		switch {
		case err == nil:
			s.evidence = append(s.evidence, evidenceRow{Kind: "binary", Path: path, Outcome: outcomePresent})
		case errors.Is(err, fs.ErrPermission):
			s.denied = append(s.denied, path)
			s.evidence = append(s.evidence, evidenceRow{Kind: "binary", Path: path, Outcome: outcomeDenied})
		}
	}
	for _, path := range s.ctx.Config.Vault.Evidence.DataDirs {
		if s.root.IsDir(path) {
			s.evidence = append(s.evidence, evidenceRow{Kind: "data_dir", Path: path, Outcome: outcomePresent})
		}
	}
}

// build assembles the two declarations from the files that parsed.
func (s *scan) build() {
	var serverFiles, agentFiles []*fileDecl
	for _, f := range s.files {
		switch f.Kind {
		case kindServer:
			serverFiles = append(serverFiles, f)
		case kindAgent:
			agentFiles = append(agentFiles, f)
		}
	}
	if len(serverFiles) > 0 {
		s.server = s.buildServer(serverFiles)
	}
	if len(agentFiles) > 0 {
		s.agent = s.buildAgent(agentFiles)
	}
}

// result assembles the status. The first degrade in the spec's order carries the
// code; every other reason is a note, so a partial says everything that is
// missing (§1.3).
func (s *scan) result() *engine.Result {
	out := data{
		Server:    s.server,
		Agent:     s.agent,
		Conflicts: s.conflicts,
		Sources:   s.sources,
		Evidence:  s.evidence,
	}
	if out.Conflicts == nil {
		out.Conflicts = []conflict{}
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
			"%d Vault path(s) refused; those declarations are missing (see sources[] and evidence[])",
			len(s.denied))
	case len(s.budget) > 0:
		res = engine.Partial(engine.CodeBudget, s.budget[0], out)
	case len(s.unparsable) > 0:
		res = engine.Partialf(engine.CodeParseFailed, out,
			"%d Vault file(s) could not be parsed; nothing from them is published (see sources[])",
			len(s.unparsable))
	case len(s.kindProblems) > 0 || len(s.conflicts) > 0:
		res = engine.Partial(engine.CodeIncomplete, s.incompleteReason(), out)
	default:
		res = engine.OK(out)
		if len(s.files) == 0 && len(s.evidence) > 0 {
			res = res.WithNote("Vault is installed and no configuration file declares it: " +
				"the server's -config and the agent's -config are argv, which this probe does not read; " +
				"evidence[] names what is here, and nothing is inferred from it")
		}
	}

	for _, path := range s.denied {
		res = res.WithNotePath("could not be read", path)
	}
	for _, msg := range s.budget[min(1, len(s.budget)):] {
		res = res.WithNote(msg)
	}
	for _, msg := range s.unparsableReason {
		res = res.WithNote("read but not understood; not published: " + msg)
	}
	for _, msg := range s.kindProblems {
		res = res.WithNote("cannot name the daemon this file configures, so it is not published: " + msg)
	}
	for _, c := range s.conflicts {
		res = res.WithNote("declared twice with different values, so the value is not published: " +
			c.Key + " (" + strings.Join(c.Paths, ", ") + ")")
	}
	for _, msg := range s.valueNotes {
		res = res.WithNote(msg)
	}
	if len(s.groups) > 1 {
		// Both entries may well have been passed to -config; only argv says so,
		// and §6.1 refuses argv. The files are published, the composition is not
		// claimed.
		res = res.WithNote("declarations were read from more than one ladder entry (" +
			strings.Join(sortedKeys(s.groups), ", ") +
			"); which -config the daemon is given is argv, so these files are a set, not provably one daemon's")
	}
	return res
}

func (s *scan) incompleteReason() string {
	if len(s.kindProblems) > 0 {
		return "a configuration file carries both daemons' stanzas or neither, and its declaration is not published"
	}
	return "the configuration files disagree about a value, and Vault documents no order that would pick one"
}

// sortAll makes two runs of the same tree agree.
func (s *scan) sortAll() {
	sort.Slice(s.conflicts, func(i, j int) bool { return s.conflicts[i].Key < s.conflicts[j].Key })
	for i := range s.conflicts {
		sort.Strings(s.conflicts[i].Paths)
	}
	sort.Slice(s.sources, func(i, j int) bool {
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
	if s.server != nil {
		s.server.sort()
	}
	if s.agent != nil {
		s.agent.sort()
	}
}

func (s *scan) addSource(path, outcome, detail string) {
	s.sources = append(s.sources, sourceRow{
		Source:  sourceVault,
		Path:    path,
		Outcome: outcome,
		Detail:  detail,
	})
}
