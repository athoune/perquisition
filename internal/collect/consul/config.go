// The ladder, the merge and the allowlist of SPECS.md §6.27.
package consul

import (
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/hclconf"
)

// fileDecl is one configuration file after parsing: its two flattened views,
// the leaf paths this build cannot model, and the registrations it declares.
// `Group` is the ladder entry the file came from — a config directory is one
// merge scope, a single -config-file is another, because the order between two
// argv flags is argv.
type fileDecl struct {
	Path    string
	Group   string
	Format  string
	Scalars map[string]string
	Lists   map[string][]string
	Complex []string
}

// scanDirs reads every configured directory. The files inside one are read in
// lexical order, which is the merge order the agent documents; ReadDir is
// sorted, so the order falls out of the listing.
func (s *scan) scanDirs() {
	cfg := s.ctx.Config.Consul
	for _, dir := range cfg.ConfigDirs {
		entries, err := s.root.ReadDir(dir)
		if err != nil {
			switch {
			case errors.Is(err, fs.ErrNotExist):
				s.addSource(dir, outcomeAbsent, "")
			case errors.Is(err, fs.ErrPermission):
				s.addSource(dir, outcomeDenied, "")
				s.denied = append(s.denied, dir)
			default:
				s.addSource(dir, outcomeUnparsable, err.Error())
				s.unparsable = append(s.unparsable, dir)
				s.unparsableReason = append(s.unparsableReason, dir+": "+err.Error())
			}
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
					"more than %d Consul configuration files; the rest were not read", cfg.Budget.MaxConfigFiles))
				return
			}
			s.readFile(dir+"/"+name, dir)
		}
	}
}

// scanFiles reads the single-file conventions. Each is its own merge scope: two
// `-config-file` flags are ordered by argv, so their relative precedence is not
// decidable from the files.
func (s *scan) scanFiles() {
	cfg := s.ctx.Config.Consul
	for _, path := range cfg.ConfigFiles {
		if len(s.files) >= cfg.Budget.MaxConfigFiles {
			s.budget = append(s.budget, fmt.Sprintf(
				"more than %d Consul configuration files; the rest were not read", cfg.Budget.MaxConfigFiles))
			return
		}
		s.readFile(path, path)
	}
}

// wanted applies the closed extension list. A file consul would not load is not
// read, and it is not published as a source either: it is not part of the
// configuration, and listing it would suggest we lost something.
func (s *scan) wanted(name string) bool {
	for _, ext := range s.ctx.Config.Consul.Extensions {
		if strings.HasSuffix(name, ext) {
			return true
		}
	}
	return false
}

// readFile parses one file into the merge and the registrations. Every failure
// keeps its own outcome: refused, cut by our cap, or outside the grammar.
func (s *scan) readFile(path, group string) {
	cfg := s.ctx.Config.Consul
	raw, truncated, err := s.root.ReadFileLimited(path, cfg.Budget.MaxConfigBytes)
	if err != nil {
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
		return
	}
	if truncated {
		// A declaration cut by our cap can invent a service or lose a token
		// slot: it is not parsed, and the cap is named as ours (rule 8).
		s.addSource(path, outcomeUnparsable, "cut by our size cap")
		s.unparsable = append(s.unparsable, path)
		s.budget = append(s.budget, fmt.Sprintf(
			"%s exceeded our %d-byte read cap and was not parsed", path, cfg.Budget.MaxConfigBytes))
		s.unparsableReason = append(s.unparsableReason, fmt.Sprintf(
			"%s exceeded our %d-byte read cap and was not parsed", path, cfg.Budget.MaxConfigBytes))
		return
	}

	parsed, err := hclconf.Parse(path, raw)
	if err != nil {
		s.addSource(path, outcomeUnparsable, err.Error())
		s.unparsable = append(s.unparsable, path)
		s.unparsableReason = append(s.unparsableReason, path+": "+err.Error())
		return
	}

	scalars, lists, complex := flatten(parsed)
	s.addSource(path, outcomeRead, "")
	s.files = append(s.files, fileDecl{
		Path:    path,
		Group:   group,
		Format:  hclconf.Format(path),
		Scalars: scalars,
		Lists:   lists,
		Complex: complex,
	})
	registrations, nodeChecks, err := extractRegistrations(parsed, path)
	if err != nil {
		// A registration this build cannot read makes the file unparsable: the
		// agent refuses such a file too, and half a catalogue is worse than a
		// named refusal.
		s.sources[len(s.sources)-1].Outcome = outcomeUnparsable
		s.sources[len(s.sources)-1].Detail = err.Error()
		s.unparsable = append(s.unparsable, path)
		s.unparsableReason = append(s.unparsableReason, path+": "+err.Error())
		s.files = s.files[:len(s.files)-1]
		return
	}
	s.groups[group] = true
	s.services = append(s.services, registrations...)
	s.checks = append(s.checks, nodeChecks...)
}

// flatten reduces a body to two views the merge can compare: scalar leaves by
// dotted path (last occurrence wins *within* a file, which is HCL's own rule),
// and list leaves as values to accumulate. The four service keys are not
// flattened: they are declarations of their own, read by services.go.
//
// This lives here, not in hclconf, because it is Consul's merge prep and not the
// grammar: Nomad's merge ignores a later empty value and replaces a `plugin`
// block, so a shared flatten would invite the wrong rule on the next collector.
func flatten(o hclconf.Body) (scalars map[string]string, lists map[string][]string, complex []string) {
	scalars = map[string]string{}
	lists = map[string][]string{}
	var walk func(prefix string, o hclconf.Body)
	walk = func(prefix string, o hclconf.Body) {
		keys := make([]string, 0, len(o))
		for k := range o {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if prefix == "" && isServiceKey(k) {
				continue
			}
			path := k
			if prefix != "" {
				path = prefix + "." + k
			}
			for _, v := range o[k] {
				switch v.Kind {
				case hclconf.KindScalar:
					scalars[path] = v.Scalar
				case hclconf.KindList:
					for _, item := range v.List {
						if item.Kind != hclconf.KindScalar {
							// A list of objects is not a setting this build
							// models; name the path rather than stringify it.
							complex = append(complex, path)
							continue
						}
						lists[path] = append(lists[path], item.Scalar)
					}
				case hclconf.KindObject:
					walk(withLabels(path, v.Labels), v.Obj)
				}
			}
		}
	}
	walk("", o)
	return scalars, lists, complex
}

// withLabels appends a labelled block's labels to its dotted path. The shared
// reader records them for Nomad (`plugin "docker"`) and Vault (`listener "tcp"`);
// a collector that dropped them would collapse `sink "a" { … }` and
// `sink "b" { … }` into one key and publish the second over the first. Consul's
// own blocks are unlabelled, so this changes nothing it publishes today, and it
// is here rather than in hclconf because the path is the merge's spelling.
func withLabels(path string, labels []string) string {
	for _, label := range labels {
		path = path + "." + label
	}
	return path
}

// secretPaths are the fields whose *presence* is the audit fact and whose value
// is the operator's. Everything under acl.tokens is a token by definition.
func isSecretPath(path string) bool {
	if path == "encrypt" {
		return true
	}
	return path == "acl.tokens" || strings.HasPrefix(path, "acl.tokens.")
}

// modelledScalars is the closed allowlist of §6.27. A path outside it is
// published by name in `unmapped[]`: telemetry and UI blocks are large, versioned
// and irrelevant to "what is this host", and their presence is the fact.
var modelledScalars = map[string]bool{
	"datacenter":       true,
	"node_name":        true,
	"node_id":          true,
	"server":           true,
	"bootstrap":        true,
	"bootstrap_expect": true,
	"bind_addr":        true,
	"advertise_addr":   true,
	"client_addr":      true,
	"domain":           true,
	"data_dir":         true,

	"ports.dns":      true,
	"ports.http":     true,
	"ports.https":    true,
	"ports.grpc":     true,
	"ports.serf_lan": true,
	"ports.serf_wan": true,
	"ports.server":   true,

	"enable_script_checks":       true,
	"enable_local_script_checks": true,

	"acl.enabled":                  true,
	"acl.default_policy":           true,
	"acl.down_policy":              true,
	"acl.enable_token_persistence": true,

	"tls.defaults.ca_file":         true,
	"tls.defaults.cert_file":       true,
	"tls.defaults.key_file":        true,
	"tls.defaults.verify_incoming": true,
	"tls.defaults.verify_outgoing": true,

	"tls.https.enabled":         true,
	"tls.https.ca_file":         true,
	"tls.https.cert_file":       true,
	"tls.https.key_file":        true,
	"tls.https.verify_incoming": true,
	"tls.https.verify_outgoing": true,
}

var modelledLists = map[string]bool{
	"retry_join":     true,
	"retry_join_wan": true,
}

// occurrence is one file's declaration of one scalar path, in read order.
type occurrence struct {
	path  string
	value string
}

// merge collapses the files into one declaration. The rules are §6.27's: a
// scalar declared in several files of one merge scope has a winner (the later
// file); a key whose merge appends is a union, never a conflict; and when two
// scopes contribute, a disagreement has no winner at all.
func (s *scan) merge() (map[string]string, map[string][]string, []string, []string, []conflict) {
	scalars := map[string]string{}
	lists := map[string][]string{}
	occurrences := map[string][]occurrence{}
	complex := map[string]bool{}
	secrets := map[string]bool{}

	for _, f := range s.files {
		for path, v := range f.Scalars {
			if isSecretPath(path) {
				secrets[path] = true
				occurrences[path] = append(occurrences[path], occurrence{path: f.Path, value: v})
				continue
			}
			occurrences[path] = append(occurrences[path], occurrence{path: f.Path, value: v})
		}
		for path, vals := range f.Lists {
			if isSecretPath(path) {
				secrets[path] = true
				continue
			}
			lists[path] = appendUnique(lists[path], vals...)
		}
		for _, path := range f.Complex {
			complex[path] = true
		}
	}

	decidable := len(s.groups) <= 1
	conflicts := []conflict{}
	for path, occs := range occurrences {
		byFile := []occurrence{}
		last := map[string]int{}
		for _, o := range occs {
			if i, ok := last[o.path]; ok {
				byFile[i] = o // the file's own rule: its last assignment wins
				continue
			}
			last[o.path] = len(byFile)
			byFile = append(byFile, o)
		}

		agree := true
		for _, o := range byFile[1:] {
			if o.value != byFile[0].value {
				agree = false
			}
		}
		if agree || len(byFile) == 1 {
			scalars[path] = byFile[len(byFile)-1].value
			continue
		}

		// A disagreement. The value is published only when the order is
		// decidable, and the conflict is published either way: two files
		// disagreeing is a finding, not an error.
		c := conflict{Key: path, Values: []conflictValue{}}
		for _, o := range byFile {
			v := o.value
			cv := conflictValue{Path: o.path}
			if isSecretPath(path) {
				cv.Value = nil
			} else {
				cv.Value = &v
			}
			c.Values = append(c.Values, cv)
		}
		if decidable {
			winner := byFile[len(byFile)-1].path
			c.Winner = &winner
			if !isSecretPath(path) {
				scalars[path] = byFile[len(byFile)-1].value
			}
		}
		conflicts = append(conflicts, c)
	}

	unmapped := []string{}
	for path := range occurrences {
		if !modelledScalars[path] && !isSecretPath(path) {
			unmapped = append(unmapped, path)
		}
	}
	for path := range lists {
		if !modelledLists[path] {
			unmapped = append(unmapped, path)
		}
	}
	for path := range complex {
		unmapped = append(unmapped, path)
	}
	sort.Strings(unmapped)

	max := s.ctx.Config.Consul.Budget.MaxUnmapped
	if len(unmapped) > max {
		unmapped = unmapped[:max]
		s.budget = append(s.budget, fmt.Sprintf(
			"%d unmodelled Consul keys; the first %d are named in unmapped[]", len(unmapped)+1, max))
	}

	secretNames := make([]string, 0, len(secrets))
	for path := range secrets {
		secretNames = append(secretNames, path)
	}
	sort.Strings(secretNames)
	sort.Slice(conflicts, func(i, j int) bool { return conflicts[i].Key < conflicts[j].Key })
	return scalars, lists, unmapped, secretNames, conflicts
}

func appendUnique(dst []string, vals ...string) []string {
	for _, v := range vals {
		seen := false
		for _, have := range dst {
			if have == v {
				seen = true
				break
			}
		}
		if !seen {
			dst = append(dst, v)
		}
	}
	return dst
}

// buildDeclared maps the merged scalars onto the allowlist. A value that is not
// the type its key requires is an error: consul refuses such a file too, and a
// boolean manufactured from a string is the kind of guess this tree forbids.
func (s *scan) buildDeclared(scalars map[string]string, lists map[string][]string) (*declared, error) {
	d := &declared{
		RetryJoin:    appendUnique([]string{}, lists["retry_join"]...),
		RetryJoinWAN: appendUnique([]string{}, lists["retry_join_wan"]...),
		ACL:          aclBlock{TokensDeclared: []string{}},
	}
	sort.Strings(d.RetryJoin)
	sort.Strings(d.RetryJoinWAN)

	d.Datacenter = sget(scalars, "datacenter")
	d.NodeName = sget(scalars, "node_name")
	d.NodeID = sget(scalars, "node_id")
	d.BindAddr = sget(scalars, "bind_addr")
	d.AdvertiseAddr = sget(scalars, "advertise_addr")
	d.ClientAddr = sget(scalars, "client_addr")
	d.Domain = sget(scalars, "domain")
	d.DataDir = sget(scalars, "data_dir")

	var err error
	if d.Server, err = sbget(scalars, "server"); err != nil {
		return nil, err
	}
	if d.Bootstrap, err = sbget(scalars, "bootstrap"); err != nil {
		return nil, err
	}
	if d.BootstrapExpect, err = siget(scalars, "bootstrap_expect"); err != nil {
		return nil, err
	}
	if d.EnableScriptChecks, err = sbget(scalars, "enable_script_checks"); err != nil {
		return nil, err
	}
	if d.EnableLocalScriptChecks, err = sbget(scalars, "enable_local_script_checks"); err != nil {
		return nil, err
	}

	for key, dst := range map[string]**int64{
		"ports.dns":      &d.Ports.DNS,
		"ports.http":     &d.Ports.HTTP,
		"ports.https":    &d.Ports.HTTPS,
		"ports.grpc":     &d.Ports.GRPC,
		"ports.serf_lan": &d.Ports.SerfLAN,
		"ports.serf_wan": &d.Ports.SerfWAN,
		"ports.server":   &d.Ports.Server,
	} {
		if *dst, err = siget(scalars, key); err != nil {
			return nil, err
		}
	}

	if d.ACL.Enabled, err = sbget(scalars, "acl.enabled"); err != nil {
		return nil, err
	}
	d.ACL.DefaultPolicy = sget(scalars, "acl.default_policy")
	d.ACL.DownPolicy = sget(scalars, "acl.down_policy")
	if d.ACL.EnableTokenPersistence, err = sbget(scalars, "acl.enable_token_persistence"); err != nil {
		return nil, err
	}
	for path := range scalars {
		if strings.HasPrefix(path, "acl.tokens.") {
			d.ACL.TokensDeclared = append(d.ACL.TokensDeclared, strings.TrimPrefix(path, "acl.tokens."))
		}
	}
	if len(d.ACL.TokensDeclared) == 0 {
		d.ACL.TokensDeclared = []string{}
	}
	sort.Strings(d.ACL.TokensDeclared)

	d.TLS.Defaults.CAFile = sget(scalars, "tls.defaults.ca_file")
	d.TLS.Defaults.CertFile = sget(scalars, "tls.defaults.cert_file")
	d.TLS.Defaults.KeyFile = sget(scalars, "tls.defaults.key_file")
	d.TLS.Defaults.KeyPresent = s.keyPresent(d.TLS.Defaults.KeyFile)
	if d.TLS.Defaults.VerifyIncoming, err = sbget(scalars, "tls.defaults.verify_incoming"); err != nil {
		return nil, err
	}
	if d.TLS.Defaults.VerifyOutgoing, err = sbget(scalars, "tls.defaults.verify_outgoing"); err != nil {
		return nil, err
	}

	if d.TLS.HTTPS.Enabled, err = sbget(scalars, "tls.https.enabled"); err != nil {
		return nil, err
	}
	d.TLS.HTTPS.CAFile = sget(scalars, "tls.https.ca_file")
	d.TLS.HTTPS.CertFile = sget(scalars, "tls.https.cert_file")
	d.TLS.HTTPS.KeyFile = sget(scalars, "tls.https.key_file")
	d.TLS.HTTPS.KeyPresent = s.keyPresent(d.TLS.HTTPS.KeyFile)
	if d.TLS.HTTPS.VerifyIncoming, err = sbget(scalars, "tls.https.verify_incoming"); err != nil {
		return nil, err
	}
	if d.TLS.HTTPS.VerifyOutgoing, err = sbget(scalars, "tls.https.verify_outgoing"); err != nil {
		return nil, err
	}
	return d, nil
}

func sget(m map[string]string, key string) *string {
	if v, ok := m[key]; ok {
		out := v
		return &out
	}
	return nil
}

func sbget(m map[string]string, key string) (*bool, error) {
	v, ok := m[key]
	if !ok {
		return nil, nil
	}
	b, err := strconv.ParseBool(strings.TrimSpace(v))
	if err != nil {
		return nil, fmt.Errorf("%s: %q is not a boolean", key, v)
	}
	return &b, nil
}

func siget(m map[string]string, key string) (*int64, error) {
	v, ok := m[key]
	if !ok {
		return nil, nil
	}
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil {
		return nil, fmt.Errorf("%s: %q is not an integer", key, v)
	}
	return &n, nil
}

// roleFrom: `server` is a boolean, and silence is not "client". A host that
// wrote nothing and a host that wrote false are different facts, and an agent
// with no file has no role at all.
func roleFrom(server *bool) string {
	switch {
	case server == nil:
		return roleUnknown
	case *server:
		return roleServer
	default:
		return roleClient
	}
}

// keyPresent is a Stat on a declared TLS path, never a read: a path is a fact,
// a byte is not, and the audit is archived.
func (s *scan) keyPresent(path *string) *bool {
	if path == nil || !strings.HasPrefix(*path, "/") {
		return nil
	}
	_, err := s.root.Stat(*path)
	switch {
	case err == nil:
		yes := true
		return &yes
	case errors.Is(err, fs.ErrNotExist):
		no := false
		return &no
	default:
		s.denied = append(s.denied, *path)
		return nil
	}
}

// buildAgent assembles the merged agent and its outcome. The four outcomes are
// facts in their own right: `absent` says the ladder was consulted and no file
// exists, `denied` that one refused us, `unparsable` that one was read and not
// understood.
func (s *scan) buildAgent() {
	a := &agent{
		ConfigPaths: []string{},
		Unmapped:    []string{},
		Secrets:     []string{},
	}
	for _, f := range s.files {
		a.ConfigPaths = append(a.ConfigPaths, f.Path)
	}
	switch {
	case len(s.files) > 0:
		a.Outcome = outcomeRead
	case len(s.denied) > 0:
		a.Outcome = outcomeDenied
	case len(s.unparsable) > 0:
		a.Outcome = outcomeUnparsable
	default:
		a.Outcome = outcomeAbsent
	}

	if len(s.files) > 0 {
		scalars, lists, unmapped, secrets, conflicts := s.merge()
		s.conflicts = conflicts
		d, err := s.buildDeclared(scalars, lists)
		if err != nil {
			a.Outcome = outcomeUnparsable
			a.Declared = nil
			s.unparsable = append(s.unparsable, "merged declaration")
			s.unparsableReason = append(s.unparsableReason, err.Error())
		} else {
			a.Declared = d
			a.Unmapped = unmapped
			a.Secrets = secrets
			a.Role = roleFrom(d.Server)
			if d.DataDir != nil && strings.HasPrefix(*d.DataDir, "/") {
				a.DataDir = s.inspectDataDir(*d.DataDir)
			}
		}
	}
	if a.Role == "" {
		a.Role = roleUnknown
	}
	s.agent = a
}

// inspectDataDir publishes the shape of the agent's state: two Stats and the
// token store's presence. The store is never opened — its entire content is
// tokens, and upstream says a persisted token outranks the configured one.
func (s *scan) inspectDataDir(path string) *dataDir {
	path = strings.TrimSuffix(path, "/")
	dd := &dataDir{Path: path}

	info, err := s.root.Stat(path)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			s.denied = append(s.denied, path)
		}
		return dd
	}
	dd.Present = true
	if !info.IsDir() {
		return dd
	}
	if st, err := s.root.Stat(path + "/raft/raft.db"); err == nil {
		dd.RaftDBPresent = true
		size := st.Size()
		dd.RaftDBBytes = &size
	}
	dd.SerfDirPresent = s.root.IsDir(path + "/serf")
	dd.PersistedACLTokens = s.root.Exists(path + "/acl-tokens.json")
	return dd
}

// scanEvidence proves the agent is installed when no file declares it. Same
// argument as §6.26's: a host whose -config-dir is elsewhere must not read as a
// host without Consul.
func (s *scan) scanEvidence() {
	for _, path := range s.ctx.Config.Consul.Evidence.Binaries {
		_, err := s.root.Stat(path)
		switch {
		case err == nil:
			s.evidence = append(s.evidence, evidenceRow{Kind: "binary", Path: path, Outcome: outcomePresent})
		case errors.Is(err, fs.ErrPermission):
			s.denied = append(s.denied, path)
			s.evidence = append(s.evidence, evidenceRow{Kind: "binary", Path: path, Outcome: outcomeDenied})
		}
	}
}

// result assembles the status. The first degrade in the spec's order carries
// the code; every other reason is a note, so a partial says everything that is
// missing (§1.3).
func (s *scan) result() *engine.Result {
	out := data{
		Agent:     s.agent,
		Services:  s.services,
		Checks:    s.checks,
		Conflicts: s.conflicts,
		Sources:   s.sources,
		Evidence:  s.evidence,
	}
	if out.Services == nil {
		out.Services = []service{}
	}
	if out.Checks == nil {
		out.Checks = []check{}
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
			"%d Consul path(s) refused; those declarations are missing (see sources[] and evidence[])",
			len(s.denied))
	case len(s.budget) > 0:
		res = engine.Partial(engine.CodeBudget, s.budget[0], out)
	case len(s.unparsable) > 0:
		res = engine.Partialf(engine.CodeParseFailed, out,
			"%d Consul file(s) could not be parsed; nothing from them is published (see sources[])",
			len(s.unparsable))
	case len(s.groups) > 1:
		res = engine.Partial(engine.CodeIncomplete,
			"more than one Consul configuration source contributed: their precedence is argv, so a conflicting key has no winner", out)
	default:
		res = engine.OK(out)
		if len(s.files) == 0 && len(s.evidence) > 0 {
			res = res.WithNote("Consul is installed and no configuration file declares it: " +
				"the agent's -config-dir or -config-file is argv, which this probe does not read; " +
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
	if len(s.groups) > 1 {
		for _, f := range s.files {
			res = res.WithNote("declaration read from " + f.Path +
				"; the precedence between two configuration sources is argv")
		}
	}
	return res
}

// sortAll makes two runs of the same tree agree. `agent.config_paths` is left
// alone: its order is the merge order, which is the fact.
func (s *scan) sortAll() {
	sort.Slice(s.services, func(i, j int) bool {
		if d := cmpStr(s.services[i].Name, s.services[j].Name); d != 0 {
			return d < 0
		}
		if d := cmpStr(s.services[i].ID, s.services[j].ID); d != 0 {
			return d < 0
		}
		return s.services[i].SourcePath < s.services[j].SourcePath
	})
	for i := range s.services {
		sort.Strings(s.services[i].Tags)
		sort.Strings(s.services[i].MetaKeys)
		if s.services[i].Tags == nil {
			s.services[i].Tags = []string{}
		}
		if s.services[i].MetaKeys == nil {
			s.services[i].MetaKeys = []string{}
		}
		if s.services[i].Checks == nil {
			s.services[i].Checks = []check{}
		}
		sortChecks(s.services[i].Checks)
	}
	sortChecks(s.checks)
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
}

func sortChecks(checks []check) {
	sort.Slice(checks, func(i, j int) bool {
		if d := cmpStr(checks[i].Name, checks[j].Name); d != 0 {
			return d < 0
		}
		return checks[i].Kind < checks[j].Kind
	})
	for i := range checks {
		sort.Strings(checks[i].HeaderKeys)
		if checks[i].HeaderKeys == nil {
			checks[i].HeaderKeys = []string{}
		}
	}
}

// cmpStr orders two optional strings with the absent value first, so a null name
// sorts before "a" rather than crashing the sort.
func cmpStr(a, b *string) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return -1
	case b == nil:
		return 1
	case *a < *b:
		return -1
	case *a > *b:
		return 1
	}
	return 0
}

func (s *scan) addSource(path, outcome, detail string) {
	s.sources = append(s.sources, sourceRow{
		Source:  sourceConsul,
		Path:    path,
		Outcome: outcome,
		Detail:  detail,
	})
}
