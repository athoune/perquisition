// The ladder, the merge and the allowlist of SPECS.md §6.28.
package nomad

import (
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/hclconf"
)

// Collect answers the section. The ladder is one directory, so "nothing here"
// is a directory that is absent, an environment file that is absent and no
// evidence: four absent rows from a host with no Nomad are not an answer.
func (c *collector) Collect(ctx *engine.Context) *engine.Result {
	s := &scan{
		ctx:       ctx,
		root:      ctx.Root,
		cfg:       ctx.Config.Nomad,
		scalars:   map[string][]occurrence{},
		lists:     map[string][]listOccurrence{},
		extracted: newExtracted(),
	}
	s.run()

	touched := false
	for _, row := range s.sources {
		if row.Outcome != outcomeAbsent {
			touched = true
		}
	}
	if len(s.files) == 0 && len(s.evidence) == 0 && !touched {
		return engine.Skippedf(engine.CodeNotFound,
			"no Nomad on this host (checked %s)", strings.Join(s.cfg.ConfigDirs, ", "))
	}
	return s.result()
}

func (s *scan) run() {
	s.scanDirs()
	s.scanEnvironment()
	s.scanEvidence()
	s.buildAgent()
	s.sortAll()
}

// scanDirs reads the packaged directory. The files inside it are read in lexical
// order, which is the merge order the agent documents; ReadDir is sorted, so the
// order falls out of the listing.
func (s *scan) scanDirs() {
	for _, dir := range s.cfg.ConfigDirs {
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
			if len(s.files) >= s.cfg.Budget.MaxConfigFiles {
				s.budget = append(s.budget, fmt.Sprintf(
					"more than %d Nomad configuration files; the rest were not read", s.cfg.Budget.MaxConfigFiles))
				return
			}
			s.readFile(dir + "/" + name)
		}
	}
}

// wanted applies the closed extension list. A file the agent would not load is
// not read and not published as a source either: it is not part of the
// configuration, and listing it would suggest we lost something.
func (s *scan) wanted(name string) bool {
	for _, ext := range s.cfg.Extensions {
		if strings.HasSuffix(name, ext) {
			return true
		}
	}
	return false
}

// readFile parses one file into the merge and the named blocks. Every failure
// keeps its own outcome: refused, cut by our cap, or outside the grammar. The
// extraction runs before anything is accumulated, so a file that is refused
// leaves no half-declaration behind.
func (s *scan) readFile(path string) {
	raw, truncated, err := s.root.ReadFileLimited(path, s.cfg.Budget.MaxConfigBytes)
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
		// A declaration cut by our cap can invent a server or lose a token slot:
		// it is not parsed, and the cap is named as ours (rule 8).
		s.addSource(path, outcomeUnparsable, "cut by our size cap")
		s.unparsable = append(s.unparsable, path)
		s.budget = append(s.budget, fmt.Sprintf(
			"%s exceeded our %d-byte read cap and was not parsed", path, s.cfg.Budget.MaxConfigBytes))
		s.unparsableReason = append(s.unparsableReason, fmt.Sprintf(
			"%s exceeded our %d-byte read cap and was not parsed", path, s.cfg.Budget.MaxConfigBytes))
		return
	}

	body, err := hclconf.Parse(path, raw)
	if err != nil {
		s.addSource(path, outcomeUnparsable, err.Error())
		s.unparsable = append(s.unparsable, path)
		s.unparsableReason = append(s.unparsableReason, path+": "+err.Error())
		return
	}

	blocks, err := extractBlocks(body, path)
	if err != nil {
		// A named block this build cannot read makes the file unparsable: the
		// agent refuses such a file too, and half a declaration is worse than a
		// named refusal.
		s.addSource(path, outcomeUnparsable, err.Error())
		s.unparsable = append(s.unparsable, path)
		s.unparsableReason = append(s.unparsableReason, path+": "+err.Error())
		return
	}

	scalars, lists, complex := flatten(body)
	for _, key := range sortedKeys(scalars) {
		s.scalars[key] = append(s.scalars[key], occurrence{path: path, value: scalars[key]})
	}
	for _, key := range sortedKeys(lists) {
		s.lists[key] = append(s.lists[key], listOccurrence{path: path, values: lists[key]})
	}
	s.complex = append(s.complex, complex...)
	s.absorb(blocks)

	s.files = append(s.files, path)
	s.addSource(path, outcomeRead, "")
}

// flatten reduces a body to the views the merge compares: scalar leaves by
// dotted path (the file's own last assignment wins, which is HCL's rule), list
// leaves as *the last assignment*, not an accumulation, and the leaves this
// build cannot model. Labels join the path, so two `sink "a"` / `sink "b"` blocks
// never collide. The subtrees published as rows of their own (plugins, host
// volumes, audit sinks and filters, consul, vault, and the client maps) are
// skipped here and read by extractBlocks.
func flatten(b hclconf.Body) (scalars map[string]string, lists map[string][]string, complex []string) {
	scalars = map[string]string{}
	lists = map[string][]string{}
	var walk func(prefix string, body hclconf.Body)
	walk = func(prefix string, body hclconf.Body) {
		for _, key := range sortedKeys(body) {
			for _, v := range body[key] {
				path := key
				if prefix != "" {
					path = prefix + "." + key
				}
				path = withLabels(path, v.Labels)
				if isBlockSubtree(path) {
					continue
				}
				switch v.Kind {
				case hclconf.KindScalar:
					scalars[path] = v.Scalar
				case hclconf.KindList:
					items := make([]string, 0, len(v.List))
					scalar := true
					for _, item := range v.List {
						if item.Kind != hclconf.KindScalar {
							scalar = false
							break
						}
						items = append(items, item.Scalar)
					}
					if !scalar {
						// A list of objects is not a setting this build models;
						// name the path rather than stringify it.
						complex = append(complex, path)
						continue
					}
					lists[path] = items
				case hclconf.KindObject:
					walk(path, v.Obj)
				}
			}
		}
	}
	walk("", b)
	return scalars, lists, complex
}

// withLabels appends a labelled block's labels to its dotted path. The reader
// records them for every agent that writes them (SPECS.md §6.27); a flatten that
// dropped them would publish `sink "a"` and `sink "b"` under one key.
func withLabels(path string, labels []string) string {
	for _, label := range labels {
		path = path + "." + label
	}
	return path
}

// blockPrefixes are the subtrees published as rows of their own. They are not
// merged as scalars, and their leaves are not named in `unmapped[]` either: a
// plugin's config map is free-form, and the row already says which keys it holds.
var blockPrefixes = []string{
	"plugin.",
	"consul.",
	"vault.",
	"audit.sink.",
	"audit.filter.",
	"client.host_volume.",
	"client.host_network.",
	"client.meta.",
	"client.options.",
	"client.chroot_env.",
}

func isBlockSubtree(path string) bool {
	for _, prefix := range blockPrefixes {
		if path == strings.TrimSuffix(prefix, ".") || strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

// listAppend and listReplace are the two list merges the daemon actually
// performs, read from its own Merge methods rather than from the prose.
const (
	listAppend  = "append"
	listReplace = "replace"
)

// kind is the type of a modelled scalar, which is what decides whether a later
// declaration is "empty" and therefore discarded. The table is small on purpose:
// a key this build cannot type is named in `unmapped[]` instead.
type kind int

const (
	kindString kind = iota
	kindBool
	kindNumber
	kindDuration
	kindPointerBool
	kindList
)

// keySpec is one modelled leaf: its type, or its list merge.
type keySpec struct {
	kind kind
	list string // listAppend|listReplace, for kindList
}

// modelled is the closed allowlist of §6.28. The type of each entry is the one
// the daemon's struct carries, because the empty test differs per type: a plain
// bool's empty value is `false` (so a later `false` is discarded) and a pointer's
// is nothing (so a later `false` wins).
var modelled = map[string]keySpec{
	"region":     {kind: kindString},
	"datacenter": {kind: kindString},
	"name":       {kind: kindString},
	"data_dir":   {kind: kindString},
	"plugin_dir": {kind: kindString},
	"bind_addr":  {kind: kindString},

	"addresses.http": {kind: kindString},
	"addresses.rpc":  {kind: kindString},
	"addresses.serf": {kind: kindString},

	"advertise.http": {kind: kindString},
	"advertise.rpc":  {kind: kindString},
	"advertise.serf": {kind: kindString},

	"ports.http": {kind: kindNumber},
	"ports.rpc":  {kind: kindNumber},
	"ports.serf": {kind: kindNumber},

	"log_level":            {kind: kindString},
	"log_json":             {kind: kindBool},
	"log_file":             {kind: kindString},
	"enable_debug":         {kind: kindBool},
	"enable_syslog":        {kind: kindBool},
	"disable_update_check": {kind: kindPointerBool},
	"leave_on_interrupt":   {kind: kindBool},
	"leave_on_terminate":   {kind: kindBool},

	"server.enabled":               {kind: kindBool},
	"server.bootstrap_expect":      {kind: kindNumber},
	"server.authoritative_region":  {kind: kindString},
	"server.non_voting_server":     {kind: kindBool},
	"server.raft_protocol":         {kind: kindNumber},
	"server.raft_logstore.backend": {kind: kindString},
	"server.data_dir":              {kind: kindString},
	"server.license_path":          {kind: kindString},
	"server.encrypt":               {kind: kindString}, // secret: name only

	"server.server_join.retry_join":     {kind: kindList, list: listReplace},
	"server.server_join.retry_max":      {kind: kindNumber},
	"server.server_join.retry_interval": {kind: kindDuration},
	"server.server_join.start_join":     {kind: kindList, list: listReplace},

	"client.enabled":                    {kind: kindBool},
	"client.servers":                    {kind: kindList, list: listAppend},
	"client.server_join.retry_join":     {kind: kindList, list: listReplace},
	"client.server_join.retry_max":      {kind: kindNumber},
	"client.server_join.retry_interval": {kind: kindDuration},
	"client.node_class":                 {kind: kindString},
	"client.node_pool":                  {kind: kindString},
	"client.disable_remote_exec":        {kind: kindBool},
	"client.state_dir":                  {kind: kindString},
	"client.alloc_dir":                  {kind: kindString},

	"client.reserved.cpu":            {kind: kindNumber},
	"client.reserved.memory":         {kind: kindNumber},
	"client.reserved.disk":           {kind: kindNumber},
	"client.reserved.reserved_ports": {kind: kindString},

	"acl.enabled":                  {kind: kindBool},
	"acl.token_ttl":                {kind: kindDuration},
	"acl.policy_ttl":               {kind: kindDuration},
	"acl.role_ttl":                 {kind: kindDuration},
	"acl.token_min_expiration_ttl": {kind: kindDuration},
	"acl.token_max_expiration_ttl": {kind: kindDuration},
	"acl.replication_token":        {kind: kindString}, // secret: name only

	"tls.http":                   {kind: kindBool},
	"tls.rpc":                    {kind: kindBool},
	"tls.ca_file":                {kind: kindString},
	"tls.cert_file":              {kind: kindString},
	"tls.key_file":               {kind: kindString},
	"tls.verify_server_hostname": {kind: kindBool},
	"tls.verify_https_client":    {kind: kindBool},
	"tls.tls_min_version":        {kind: kindString},
	"tls.rpc_upgrade_mode":       {kind: kindBool},

	"ui.enabled":        {kind: kindBool},
	"ui.show_cli_hints": {kind: kindBool},
	"ui.consul.ui_url":  {kind: kindString},
	"ui.vault.ui_url":   {kind: kindString},
	"ui.label.text":     {kind: kindString},

	"audit.enabled": {kind: kindBool},
}

// secretPaths are the modelled leaves whose value is never published. The blocks'
// secrets (consul.token, consul.auth, vault.token) are recorded by extractBlocks,
// because their subtrees are rows, not scalars.
var secretPaths = map[string]bool{
	"server.encrypt":        true,
	"acl.replication_token": true,
}

func isSecret(path string) bool { return secretPaths[path] }

// publishedValue returns nil for a secret: a conflict about the gossip key is
// still a conflict, and the key itself is the operator's.
func publishedValue(path, value string) *string {
	if isSecret(path) {
		return nil
	}
	v := value
	return &v
}

// empty reports whether a declaration fails its field's empty test, which is the
// test the daemon applies to every later file. A pointer field is never empty:
// `false` is a value there, not an absence.
func empty(k kind, value string) bool {
	switch k {
	case kindString:
		return value == ""
	case kindBool:
		return value != "true"
	case kindNumber:
		n, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
		return err == nil && n == 0
	case kindDuration:
		d, err := time.ParseDuration(strings.TrimSpace(value))
		return err == nil && d == 0
	default:
		return false
	}
}

// validate refuses a value that is not the type its key requires. The agent
// refuses such a file too, and a boolean manufactured from a string is the kind
// of guess a reader acts on.
func validate(path string, spec keySpec, value string) error {
	switch spec.kind {
	case kindBool, kindPointerBool:
		if _, err := strconv.ParseBool(strings.TrimSpace(value)); err != nil {
			return fmt.Errorf("%s: %q is not a boolean", path, value)
		}
	case kindNumber:
		if _, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64); err != nil {
			return fmt.Errorf("%s: %q is not an integer", path, value)
		}
	case kindDuration:
		if _, err := time.ParseDuration(strings.TrimSpace(value)); err != nil {
			return fmt.Errorf("%s: %q is not a duration", path, value)
		}
	}
	return nil
}

// mergeScalars applies the daemon's per-field merge: the first declaration holds,
// a later non-empty one overrides it, and a later empty one is discarded and
// published in `ignored[]`. Two declarations that both took effect and disagree
// are a `conflicts[]` row, with the later one as the winner.
func (s *scan) mergeScalars() (map[string]string, error) {
	out := map[string]string{}
	for _, path := range sortedKeys(s.scalars) {
		spec, ok := modelled[path]
		if !ok || spec.kind == kindList {
			continue
		}
		occs := s.scalars[path]
		for _, occ := range occs {
			if err := validate(path, spec, occ.value); err != nil {
				return nil, err
			}
		}

		effective := occs[0]
		participating := []occurrence{effective}
		for _, occ := range occs[1:] {
			if empty(spec.kind, occ.value) {
				s.ignored = append(s.ignored, ignoredRow{
					Path: occ.path, Key: path, Value: publishedValue(path, occ.value), Reason: reasonEmpty,
				})
				continue
			}
			participating = append(participating, occ)
			effective = occ
		}

		out[path] = effective.value
		disagree := false
		for _, occ := range participating[1:] {
			if occ.value != participating[0].value {
				disagree = true
			}
		}
		if !disagree {
			continue
		}
		c := conflict{Key: path, WinnerPath: effective.path, Values: []conflictValue{}}
		for _, occ := range participating {
			c.Values = append(c.Values, conflictValue{Path: occ.path, Value: publishedValue(path, occ.value)})
		}
		s.conflicts = append(s.conflicts, c)
	}
	return out, nil
}

// mergeLists applies the two list rules: an appended list is the union across
// files, a replaced one is the last non-empty declaration and every loser is
// published in `ignored[]` — `empty` for a list that was written empty,
// `replaced` for one that a later file threw away whole.
func (s *scan) mergeLists() map[string][]string {
	out := map[string][]string{}
	for _, path := range sortedKeys(s.lists) {
		spec, ok := modelled[path]
		if !ok || spec.kind != kindList {
			continue
		}
		occs := s.lists[path]
		if spec.list == listAppend {
			union := []string{}
			for _, occ := range occs {
				union = appendUnique(union, occ.values...)
			}
			sort.Strings(union)
			out[path] = union
			continue
		}

		var effective *listOccurrence
		for i := range occs {
			occ := occs[i]
			if len(occ.values) == 0 {
				s.ignored = append(s.ignored, ignoredRow{Path: occ.path, Key: path, Reason: reasonEmpty})
				continue
			}
			if effective != nil {
				s.ignored = append(s.ignored, ignoredRow{
					Path: effective.path, Key: path, Reason: reasonReplaced,
				})
			}
			effective = &occs[i]
		}
		if effective != nil {
			values := append([]string{}, effective.values...)
			sort.Strings(values)
			out[path] = values
		}
	}
	return out
}

// computeUnmapped names every leaf this build does not model, capped and sorted:
// telemetry, autopilot, sentinel and RPC tuning are large, versioned, and
// irrelevant to "what is this host" — their presence is the fact.
func (s *scan) computeUnmapped() {
	set := map[string]bool{}
	for path := range s.scalars {
		if _, ok := modelled[path]; !ok && !isSecret(path) {
			set[path] = true
		}
	}
	for path := range s.lists {
		if _, ok := modelled[path]; !ok {
			set[path] = true
		}
	}
	for _, path := range s.complex {
		set[path] = true
	}
	unmapped := make([]string, 0, len(set))
	for path := range set {
		unmapped = append(unmapped, path)
	}
	sort.Strings(unmapped)
	max := s.cfg.Budget.MaxUnmapped
	if len(unmapped) > max {
		s.budget = append(s.budget, fmt.Sprintf(
			"%d unmodelled Nomad keys; the first %d are named in unmapped[]", len(unmapped), max))
		unmapped = unmapped[:max]
	}
	s.unmapped = unmapped
}

// computeSecrets collects the names of the material the files carry. A name is
// the audit fact; its value is the operator's.
func (s *scan) computeSecrets() {
	set := map[string]bool{}
	for path := range s.scalars {
		if isSecret(path) {
			set[path] = true
		}
	}
	for name := range s.extracted.secrets {
		set[name] = true
	}
	names := make([]string, 0, len(set))
	for name := range set {
		names = append(names, name)
	}
	sort.Strings(names)
	s.secrets = names
}

// buildAgent assembles the merged declaration and its outcome. The four outcomes
// are facts in their own right: `absent` says the ladder was consulted and no
// file exists, `denied` that one refused us, `unparsable` that one was read and
// not understood.
func (s *scan) buildAgent() {
	a := &agent{
		ConfigPaths: []string{},
		Unmapped:    []string{},
		Secrets:     []string{},
		Environment: s.environment,
	}
	a.ConfigPaths = append(a.ConfigPaths, s.files...)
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
		scalars, err := s.mergeScalars()
		if err == nil {
			var d *declared
			d, err = s.buildDeclared(scalars, s.mergeLists())
			if err == nil {
				a.Declared = d
				a.Role = roleFrom(d.Server.Enabled, d.Client.Enabled)
				if d.DataDir != nil && strings.HasPrefix(*d.DataDir, "/") {
					a.DataDir = s.inspectDataDir(*d.DataDir, d)
				}
				s.computeUnmapped()
				s.computeSecrets()
				a.Unmapped = s.unmapped
				a.Secrets = s.secrets
			}
		}
		if err != nil {
			a.Outcome = outcomeUnparsable
			a.Declared = nil
			s.unparsable = append(s.unparsable, "merged declaration")
			s.unparsableReason = append(s.unparsableReason, err.Error())
		}
	}
	if a.Role == "" {
		a.Role = roleUnknown
	}
	s.agent = a
}

// roleFrom derives the role from the two switches. Silence is not a role: an
// agent with neither enabled is a configuration the daemon refuses to start,
// which is a fact about the files and not a verdict on the process.
func roleFrom(server, client *bool) string {
	s := server != nil && *server
	c := client != nil && *client
	switch {
	case s && c:
		return roleBoth
	case s:
		return roleServer
	case c:
		return roleClient
	default:
		return roleNone
	}
}

func (s *scan) addSource(path, outcome, detail string) {
	s.sources = append(s.sources, sourceRow{
		Source:  sourceNomad,
		Path:    path,
		Outcome: outcome,
		Detail:  detail,
	})
}

// scanEvidence proves the agent is installed when no file declares it. Same
// argument as §6.26's: a host whose -config is elsewhere must not read as a host
// without Nomad. A data directory is evidence that an agent has *run*, and is
// never read as the configured one.
func (s *scan) scanEvidence() {
	for _, path := range s.cfg.Evidence.Binaries {
		s.statEvidence("binary", path)
	}
	for _, path := range s.cfg.Evidence.DataDirs {
		s.statEvidence("data_dir", path)
	}
}

func (s *scan) statEvidence(kind, path string) {
	_, err := s.root.Stat(path)
	switch {
	case err == nil:
		s.evidence = append(s.evidence, evidenceRow{Kind: kind, Path: path, Outcome: outcomePresent})
	case errors.Is(err, fs.ErrPermission):
		s.denied = append(s.denied, path)
		s.evidence = append(s.evidence, evidenceRow{Kind: kind, Path: path, Outcome: outcomeDenied})
	}
}

// result assembles the status. The first degrade in the spec's order carries the
// code; every other reason is a note, so a partial says everything that is
// missing (§1.3).
func (s *scan) result() *engine.Result {
	out := data{
		Agent:     s.agent,
		Conflicts: s.conflicts,
		Ignored:   s.ignored,
		Sources:   s.sources,
		Evidence:  s.evidence,
	}
	if out.Conflicts == nil {
		out.Conflicts = []conflict{}
	}
	if out.Ignored == nil {
		out.Ignored = []ignoredRow{}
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
			"%d Nomad path(s) refused; those declarations are missing (see sources[] and evidence[])",
			len(s.denied))
	case len(s.budget) > 0:
		res = engine.Partial(engine.CodeBudget, s.budget[0], out)
	case len(s.unparsable) > 0:
		res = engine.Partialf(engine.CodeParseFailed, out,
			"%d Nomad file(s) could not be parsed; nothing from them is published (see sources[])",
			len(s.unparsable))
	default:
		res = engine.OK(out)
	}

	if len(s.files) == 0 && len(s.evidence) > 0 {
		res = res.WithNote("Nomad is installed and no configuration file declares it: " +
			"the agent's -config (and -dev, which enables both modes) is argv, which this probe does not read; " +
			"evidence[] names what is here, and nothing is inferred from it")
	}
	if s.agent != nil && s.agent.Declared != nil {
		res = res.WithNote("consul[] and ui are declarations only: Nomad merges its own default blocks for both " +
			"when no file sets them, and this collector publishes no default the host never wrote")
		if s.agent.Role == roleNone {
			res = res.WithNote("the files enable neither server nor client mode; the agent refuses to start configured this way")
		}
	}
	switch s.environment.Outcome {
	case outcomeDenied:
		res = res.WithNote("could not be read: " + s.environment.Path)
	case outcomeUnparsable:
		res = res.WithNote("read but not understood; its variable names are not published: " + s.environment.Path)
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
	return res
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

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
