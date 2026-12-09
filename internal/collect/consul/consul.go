// Package consul reports the Consul agent this host declares (SPECS.md §6.27):
// datacenter, node, role, join targets, addresses, ports, TLS material, ACL
// *names*, and the services and checks the files register.
//
// The merge order is the grammar. Consul documents the precedence as "command
// line arguments, configuration files", and the files as loaded "in lexical
// order… configurations specified later are merged into configuration specified
// earlier. In most cases, 'merge' means that the later version overrides the
// earlier one. In some cases, such as event handlers, merging appends." So:
//
//   - config_paths[] is in read order, not sorted — the second list in this spec
//     exempted from AGENTS rule 5, after §6.25's, for the same reason: a sorted
//     list is the same names with the winner's identity removed;
//   - a scalar declared in two files of one directory has a decidable winner, so
//     conflicts[] publishes both paths and the winner: two files disagreeing
//     about `server` is how a half-migrated host looks;
//   - a list key is accumulated and never reported as a conflict, because this
//     build does not keep a per-key table upstream is free to change;
//   - across two ladder directories the order is argv, so conflicts carry
//     winner_path: null and the result is partial.
//
// Everything published is a declaration. The catalogue the cluster holds, the
// agent's runtime state and its member list are not files, and §1.2 forbids the
// API that would answer them.
package consul

import (
	"strings"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/fsx"
	"github.com/athoune/perquisition/internal/outcomes"
)

// The published outcome vocabulary, reused from §6.22, §6.25 and §6.26.
const (
	outcomeRead       = outcomes.Read
	outcomeAbsent     = outcomes.Absent
	outcomeDenied     = outcomes.Denied
	outcomeUnparsable = outcomes.Unparsable
	outcomePresent    = "present"
)

// The role vocabulary. `server` is a boolean in the file, and silence is not
// "client": an agent that says nothing takes the default, which is client, but a
// host that never wrote it and a host that wrote false are different facts.
const (
	roleServer  = "server"
	roleClient  = "client"
	roleUnknown = "unknown"
)

const sourceConsul = "consul"

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name: "consul",
		Summary: "Consul agent declaration: datacenter, role, join targets, TLS paths, " +
			"ACL token names and the service/check catalogue the files register",
		// File reads only: an image answers it completely.
		RuntimeOnly: false,
		// /etc/consul.d is 0750 consul:consul on some distributions; the
		// refusal is a `partial` naming the directory.
		Privileged: true,
		Priority:   50,
	}
}

// data is the collector's answer. Every list is non-nil and sorted, except
// `agent.config_paths`, which is in read order because that order is the fact.
type data struct {
	Agent     *agent        `json:"agent"`
	Services  []service     `json:"services"`
	Checks    []check       `json:"checks"` // node-level: declared outside any service
	Conflicts []conflict    `json:"conflicts"`
	Sources   []sourceRow   `json:"sources"`
	Evidence  []evidenceRow `json:"evidence"`
}

// agent is the merged declaration of one host's agent. There is one agent per
// host in this cut, the §6.25 rule for a daemon that owns a host-wide identity.
type agent struct {
	ConfigPaths []string  `json:"config_paths"` // READ ORDER, not sorted
	Outcome     string    `json:"outcome"`
	Role        string    `json:"role"`
	Declared    *declared `json:"declared"` // null when no file could be read
	Unmapped    []string  `json:"unmapped"` // dotted paths, names only
	Secrets     []string  `json:"secrets"`  // field names, never values
	DataDir     *dataDir  `json:"data_dir,omitempty"`
}

// declared is the allowlist of agent settings this build models. A scalar is a
// pointer because "the files never said" and "the files said false" are
// different facts; a list is always an array.
type declared struct {
	Datacenter              *string  `json:"datacenter"`
	NodeName                *string  `json:"node_name"`
	NodeID                  *string  `json:"node_id"`
	Server                  *bool    `json:"server"`
	Bootstrap               *bool    `json:"bootstrap"`
	BootstrapExpect         *int64   `json:"bootstrap_expect"`
	RetryJoin               []string `json:"retry_join"`
	RetryJoinWAN            []string `json:"retry_join_wan"`
	BindAddr                *string  `json:"bind_addr"`
	AdvertiseAddr           *string  `json:"advertise_addr"`
	ClientAddr              *string  `json:"client_addr"`
	Domain                  *string  `json:"domain"`
	DataDir                 *string  `json:"data_dir"`
	Ports                   ports    `json:"ports"`
	EnableScriptChecks      *bool    `json:"enable_script_checks"`
	EnableLocalScriptChecks *bool    `json:"enable_local_script_checks"`
	ACL                     aclBlock `json:"acl"`
	TLS                     tlsBlock `json:"tls"`
}

// ports is the closed list §6.27 publishes. `https` is -1 when the agent
// disables it, which is why the field is a number and not a port range.
type ports struct {
	DNS     *int64 `json:"dns"`
	HTTP    *int64 `json:"http"`
	HTTPS   *int64 `json:"https"`
	GRPC    *int64 `json:"grpc"`
	SerfLAN *int64 `json:"serf_lan"`
	SerfWAN *int64 `json:"serf_wan"`
	Server  *int64 `json:"server"`
}

// aclBlock publishes the switch and the *names* of the token slots the files
// set. The tokens themselves are in `secrets[]`, by name, never by value.
type aclBlock struct {
	Enabled                *bool    `json:"enabled"`
	DefaultPolicy          *string  `json:"default_policy"`
	DownPolicy             *string  `json:"down_policy"`
	EnableTokenPersistence *bool    `json:"enable_token_persistence"`
	TokensDeclared         []string `json:"tokens_declared"`
}

// tlsBlock publishes two of the four TLS sections: `defaults`, which every
// listener inherits, and `https`, which is the one a client-facing audit cares
// about. `internal_rpc` and `grpc` are unmodelled and named in `unmapped[]`.
type tlsBlock struct {
	Defaults tlsDefaults `json:"defaults"`
	HTTPS    tlsHTTPS    `json:"https"`
}

// tlsDefaults is the section every listener inherits. It has no `enabled`: the
// switch lives on the individual listener blocks, and inventing one here would
// publish a field the file cannot set.
type tlsDefaults struct {
	CAFile         *string `json:"ca_file"`
	CertFile       *string `json:"cert_file"`
	KeyFile        *string `json:"key_file"`
	KeyPresent     *bool   `json:"key_present"` // a Stat; the bytes are never read
	VerifyIncoming *bool   `json:"verify_incoming"`
	VerifyOutgoing *bool   `json:"verify_outgoing"`
}

// tlsHTTPS is the client-facing listener: it carries the one `enabled` this
// build models, and the same material as `defaults`.
type tlsHTTPS struct {
	Enabled        *bool   `json:"enabled"`
	CAFile         *string `json:"ca_file"`
	CertFile       *string `json:"cert_file"`
	KeyFile        *string `json:"key_file"`
	KeyPresent     *bool   `json:"key_present"`
	VerifyIncoming *bool   `json:"verify_incoming"`
	VerifyOutgoing *bool   `json:"verify_outgoing"`
}

// dataDir is the shape of the agent's data directory. `persisted_acl_tokens` is
// a Stat on acl-tokens.json: that file's entire content is tokens, so it is
// named and never opened (upstream: a persisted token outranks the configured
// one).
type dataDir struct {
	Path               string `json:"path"`
	Present            bool   `json:"present"`
	RaftDBPresent      bool   `json:"raft_db_present"`
	RaftDBBytes        *int64 `json:"raft_db_bytes"`
	SerfDirPresent     bool   `json:"serf_dir_present"`
	PersistedACLTokens bool   `json:"persisted_acl_tokens"`
}

// service is one declaration: what the agent would register from this host's
// configuration at start, not what the catalogue holds.
type service struct {
	Name       *string  `json:"name"`
	ID         *string  `json:"id"`
	SourcePath string   `json:"source_path"`
	Address    *string  `json:"address"`
	Port       *int64   `json:"port"`
	Tags       []string `json:"tags"`
	MetaKeys   []string `json:"meta_keys"` // names: a value can hold anything
	Checks     []check  `json:"checks"`
}

// check is published by shape, not by body: a script check's argv is arbitrary
// code and carries credentials, and a check header is where a bearer token
// lives in practice.
type check struct {
	Name          *string  `json:"name"`
	ServiceName   *string  `json:"service_name,omitempty"` // node-level checks omit it
	SourcePath    string   `json:"source_path"`
	Kind          string   `json:"kind"` // http|tcp|grpc|script|docker|alias|ttl|unknown
	Target        *string  `json:"target"`
	HeaderKeys    []string `json:"header_keys"`
	Program       *string  `json:"program,omitempty"`    // a script check's executable
	ArgsCount     *int     `json:"args_count,omitempty"` // the count, never the argv
	Interval      *string  `json:"interval"`
	Timeout       *string  `json:"timeout"`
	TLSSkipVerify *bool    `json:"tls_skip_verify"`
	Notes         *string  `json:"notes"`
}

// conflict is one scalar key the files disagree about. `winner_path` is null
// when two ladder directories contribute, because which -config-dir the agent
// is given is argv.
type conflict struct {
	Key    string          `json:"key"`
	Values []conflictValue `json:"values"`
	Winner *string         `json:"winner_path"`
}

// conflictValue is one file's declaration. `value` is null for a key in
// `secrets[]`: a conflict is still a fact, the value is not ours to publish.
type conflictValue struct {
	Path  string  `json:"path"`
	Value *string `json:"value"`
}

// sourceRow is one ladder entry: a directory or a file.
type sourceRow struct {
	Source  string `json:"source"`
	Path    string `json:"path"`
	Outcome string `json:"outcome"`
	Detail  string `json:"detail,omitempty"`
}

// evidenceRow is what proves the agent is installed when no file declares it.
type evidenceRow struct {
	Kind    string `json:"kind"`
	Path    string `json:"path"`
	Outcome string `json:"outcome"`
}

// scan carries one collection.
type scan struct {
	ctx  *engine.Context
	root *fsx.Root

	files     []fileDecl // read order
	sources   []sourceRow
	evidence  []evidenceRow
	services  []service
	checks    []check
	conflicts []conflict

	denied           []string
	budget           []string
	unparsable       []string
	unparsableReason []string

	groups map[string]bool // which ladder entries contributed files

	agent *agent
}

func (c *collector) Collect(ctx *engine.Context) *engine.Result {
	s := &scan{ctx: ctx, root: ctx.Root, groups: map[string]bool{}}
	s.run()

	// "Nothing here" is a ladder nobody answered: four absent rows from a host
	// with no Consul are not an answer, and `skipped` is the code that says so.
	ladderTouched := false
	for _, row := range s.sources {
		if row.Outcome != outcomeAbsent {
			ladderTouched = true
		}
	}
	if len(s.files) == 0 && len(s.evidence) == 0 && !ladderTouched {
		return engine.Skippedf(engine.CodeNotFound,
			"no Consul on this host (checked %s)",
			strings.Join(append(append([]string{}, ctx.Config.Consul.ConfigDirs...),
				ctx.Config.Consul.ConfigFiles...), ", "))
	}
	return s.result()
}

func (s *scan) run() {
	s.scanDirs()
	s.scanFiles()
	s.scanEvidence()
	s.buildAgent()
	s.sortAll()
}
