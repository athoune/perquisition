// Parsers for the two etcd grammars. Both end in the same map of flag names:
// the RHEL EnvironmentFile spells them `ETCD_INITIAL_CLUSTER_STATE` and etcd's
// `--config-file` spells them `initial-cluster-state`, and etcd unmarshals both
// into one flag set — which is why one allowlist serves the two.
package etcd

import (
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// parseFile turns one ladder entry into an instance. A file that cannot be read
// as its grammar is `unparsable` and publishes no declaration: half a
// declaration reads like the whole one, and etcd would refuse the file too.
func (s *scan) parseFile(path string, raw []byte) (instance, string) {
	inst := instance{
		ID:          kindPackaged + ":" + path,
		Kind:        kindPackaged,
		Format:      formatFor(path),
		ConfigPaths: []string{path},
		Unmapped:    []string{},
	}

	var (
		values map[string][]string
		err    error
	)
	if inst.Format == formatYAML {
		values, err = parseYAML(raw)
	} else {
		values, err = parseEnv(raw)
	}
	if err != nil {
		inst.Outcome = outcomeUnparsable
		inst.Role = roleUnknown
		return inst, err.Error()
	}

	inst.Declared, inst.Unmapped, err = s.buildDeclared(values)
	if err != nil {
		inst.Declared = nil
		inst.Unmapped = []string{}
		inst.Outcome = outcomeUnparsable
		inst.Role = roleUnknown
		return inst, err.Error()
	}

	inst.Outcome = outcomeRead
	inst.Role = roleFrom(inst.Declared.Proxy)

	if dir := inst.Declared.DataDir; dir != nil {
		if !strings.HasPrefix(*dir, "/") {
			// The default is ${name}.etcd relative to the daemon's working
			// directory, which is a process property (§6.17), not a file one.
			s.incomplete = append(s.incomplete, fmt.Sprintf(
				"%s declares a relative data_dir (%q): its member state is not decidable from the files", path, *dir))
			return inst, ""
		}
		inst.DataDir = s.inspectDataDir(*dir)
		if contains(inst.Unmapped, "wal-dir") {
			// A dedicated WAL directory means member/wal is not where the WAL
			// lives: publishing the count anyway would describe the wrong
			// directory (§6.13's lesson, applied to a listing).
			inst.DataDir.WALSegments = nil
			s.incomplete = append(s.incomplete, fmt.Sprintf(
				"%s declares wal-dir, which this build does not model: the WAL segment count is null rather than taken from member/wal", path))
		}
	}
	return inst, ""
}

// parseEnv reads an EnvironmentFile: one `KEY=VALUE` per line, `#` and `;`
// comments, shell-like quotes stripped. systemd applies the last assignment of
// a key, and so does the process environment, so the last one wins here too.
func parseEnv(raw []byte) (map[string][]string, error) {
	out := map[string][]string{}
	for i, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d is not KEY=VALUE", i+1)
		}
		key = strings.TrimSpace(key)
		if !strings.HasPrefix(key, "ETCD_") {
			// The packaging's own variables (DAEMON_ARGS, …) are not etcd
			// flags; the flags are what this reader models.
			continue
		}
		out[flagFromEnv(key)] = []string{unquote(strings.TrimSpace(val))}
	}
	return out, nil
}

// flagFromEnv is etcd's own rule: `ETCD_` prefix, underscores for dashes.
func flagFromEnv(key string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimPrefix(key, "ETCD_"), "_", "-"))
}

func unquote(v string) string {
	if len(v) >= 2 {
		if (v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'') {
			return v[1 : len(v)-1]
		}
	}
	return v
}

// parseYAML reads a --config-file as etcd does: flag names as keys, and lists
// as lists because the flags that became lists in 3.4 (log-outputs) are lists
// there. A file that is not a flat mapping of scalars and lists is not an etcd
// configuration, and saying so beats flattening it into something that parses.
func parseYAML(raw []byte) (map[string][]string, error) {
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for key, value := range doc {
		vals, err := scalarValues(value)
		if err != nil {
			return nil, fmt.Errorf("key %q: %w", key, err)
		}
		if vals == nil {
			// A key with no value declares nothing; etcd would treat it as the
			// flag's default, which is not a declaration of this file.
			continue
		}
		out[key] = vals
	}
	return out, nil
}

// scalarValues flattens one YAML value into its string spellings. A nested map
// is refused: etcd's configuration is flat, so a map is either a file that is
// not this file, or a construct this build does not know.
func scalarValues(v any) ([]string, error) {
	switch t := v.(type) {
	case nil:
		return nil, nil
	case string:
		return []string{t}, nil
	case bool:
		return []string{strconv.FormatBool(t)}, nil
	case int:
		return []string{strconv.FormatInt(int64(t), 10)}, nil
	case int64:
		return []string{strconv.FormatInt(t, 10)}, nil
	case uint64:
		return []string{strconv.FormatUint(t, 10)}, nil
	case float64:
		return []string{strconv.FormatFloat(t, 'f', -1, 64)}, nil
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			one, err := scalarValues(item)
			if err != nil {
				return nil, err
			}
			if len(one) != 1 {
				return nil, errors.New("a list element is not a scalar")
			}
			out = append(out, one[0])
		}
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported value type %T (etcd's configuration is flat)", v)
	}
}

// buildDeclared maps the allowlist of §6.26 onto the parsed keys, and returns
// every key it does not model as a *name*: a flag may hold a path to material or
// a token, and the audit archives what it publishes.
func (s *scan) buildDeclared(values map[string][]string) (*declared, []string, error) {
	d := &declared{
		ListenClientURLs:         []string{},
		AdvertiseClientURLs:      []string{},
		ListenPeerURLs:           []string{},
		InitialAdvertisePeerURLs: []string{},
		InitialCluster:           []member{},
		ListenMetricsURLs:        []string{},
	}
	unmapped := []string{}

	for key, vals := range values {
		var err error
		switch key {
		case "name":
			d.Name, err = one(key, vals)
		case "data-dir":
			d.DataDir, err = one(key, vals)
		case "listen-client-urls":
			d.ListenClientURLs = list(vals)
		case "advertise-client-urls":
			d.AdvertiseClientURLs = list(vals)
		case "listen-peer-urls":
			d.ListenPeerURLs = list(vals)
		case "initial-advertise-peer-urls":
			d.InitialAdvertisePeerURLs = list(vals)
		case "initial-cluster":
			d.InitialCluster, err = parseInitialCluster(vals)
		case "initial-cluster-token":
			d.InitialClusterToken, err = one(key, vals)
		case "initial-cluster-state":
			d.InitialClusterState, err = one(key, vals)
		case "client-cert-auth":
			d.ClientCertAuth, err = boolean(key, vals)
		case "trusted-ca-file":
			d.TrustedCAFile, err = one(key, vals)
		case "cert-file":
			d.CertFile, err = one(key, vals)
		case "key-file":
			d.KeyFile, err = one(key, vals)
		case "peer-client-cert-auth":
			d.PeerClientCertAuth, err = boolean(key, vals)
		case "peer-trusted-ca-file":
			d.PeerTrustedCAFile, err = one(key, vals)
		case "peer-cert-file":
			d.PeerCertFile, err = one(key, vals)
		case "peer-key-file":
			d.PeerKeyFile, err = one(key, vals)
		case "quota-backend-bytes":
			d.QuotaBackendBytes, err = integer(key, vals)
		case "auto-compaction-mode":
			d.AutoCompactionMode, err = one(key, vals)
		case "auto-compaction-retention":
			d.AutoCompactionRetention, err = one(key, vals)
		case "snapshot-count":
			d.SnapshotCount, err = integer(key, vals)
		case "max-snapshots":
			d.MaxSnapshots, err = integer(key, vals)
		case "max-wals":
			d.MaxWALs, err = integer(key, vals)
		case "listen-metrics-urls":
			d.ListenMetricsURLs = list(vals)
		case "proxy":
			d.Proxy, err = one(key, vals)
		default:
			unmapped = append(unmapped, key)
			continue
		}
		if err != nil {
			return nil, nil, err
		}
	}

	// The two keys are material, so their presence is a Stat and their bytes are
	// never read (§6.15, §6.22).
	d.KeyPresent = s.keyPresent(d.KeyFile)
	d.PeerKeyPresent = s.keyPresent(d.PeerKeyFile)

	sort.Strings(unmapped)
	return d, unmapped, nil
}

// one returns the single value of a scalar key, or an error when the file gave
// it a list: etcd would refuse the flag, and so does this reader.
func one(key string, vals []string) (*string, error) {
	if len(vals) != 1 {
		return nil, fmt.Errorf("%s takes one value, the file gives %d", key, len(vals))
	}
	v := vals[0]
	return &v, nil
}

func list(vals []string) []string {
	out := []string{}
	for _, v := range vals {
		for _, part := range strings.Split(v, ",") {
			part = strings.TrimSpace(part)
			if part != "" {
				out = append(out, part)
			}
		}
	}
	return out
}

func boolean(key string, vals []string) (*bool, error) {
	s, err := one(key, vals)
	if err != nil {
		return nil, err
	}
	b, err := strconv.ParseBool(*s)
	if err != nil {
		return nil, fmt.Errorf("%s: %q is not a boolean", key, *s)
	}
	return &b, nil
}

func integer(key string, vals []string) (*int64, error) {
	s, err := one(key, vals)
	if err != nil {
		return nil, err
	}
	n, err := strconv.ParseInt(*s, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("%s: %q is not an integer", key, *s)
	}
	return &n, nil
}

// parseInitialCluster reads `name=peer_url,name=peer_url`. A token without `=`
// makes the daemon refuse the configuration, so publishing the remaining tokens
// would describe a member that cannot start: the instance is unparsable instead.
func parseInitialCluster(vals []string) ([]member, error) {
	out := []member{}
	for _, v := range vals {
		for _, token := range strings.Split(v, ",") {
			token = strings.TrimSpace(token)
			if token == "" {
				continue
			}
			name, url, ok := strings.Cut(token, "=")
			name = strings.TrimSpace(name)
			url = strings.TrimSpace(url)
			if !ok || name == "" || url == "" {
				return nil, fmt.Errorf("initial-cluster: %q is not name=peer_url", token)
			}
			out = append(out, member{Name: name, PeerURL: url})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// roleFrom follows etcd's documented proxy default, "off". It is the one default
// in this section that does not depend on the daemon's working directory.
func roleFrom(proxy *string) string {
	if proxy == nil {
		return roleMember
	}
	switch strings.TrimSpace(*proxy) {
	case "off":
		return roleMember
	case "on", "readonly":
		return roleProxy
	default:
		return roleUnknown
	}
}

// keyPresent is a Stat on a declared TLS path: a path is a fact, a byte is not.
// A relative path is not resolvable from a file (the daemon's cwd decides), so
// the answer is null rather than a guess.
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

// inspectDataDir publishes the shape of a member directory: presence, the
// backend's size, and how many WAL segments and snapshots sit beside it. None of
// it is parsed — the store is out (§6.22).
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
		// A file where a directory was declared: present, and there is nothing
		// to list. Publishing zeros would claim an empty member we never saw.
		return dd
	}

	if st, err := s.root.Stat(path + "/member/snap/db"); err == nil {
		dd.DBPresent = true
		size := st.Size()
		dd.DBBytes = &size
	}

	var walTrunc, snapTrunc bool
	dd.WALSegments, walTrunc = s.countDir(path+"/member/wal", ".wal")
	dd.Snapshots, snapTrunc = s.countDir(path+"/member/snap", ".snap")
	dd.Truncated = walTrunc || snapTrunc
	if dd.Truncated {
		s.budget = append(s.budget, fmt.Sprintf(
			"%s: a member listing exceeded our %d-entry cap, so the count is a lower bound",
			path, s.ctx.Config.Etcd.Budget.MaxDirEntries))
	}
	return dd
}

// countDir returns nil unless the directory answered: 0 is a directory we
// listed and found empty, null is a directory that is not there or refused us.
func (s *scan) countDir(dir, suffix string) (*int, bool) {
	entries, err := s.root.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			s.denied = append(s.denied, dir)
		}
		return nil, false
	}
	max := s.ctx.Config.Etcd.Budget.MaxDirEntries
	n := 0
	truncated := false
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), suffix) {
			continue
		}
		if n >= max {
			truncated = true
			break
		}
		n++
	}
	return &n, truncated
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
