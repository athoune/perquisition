package datadog

import (
	"fmt"
	"sort"
	"strings"

	"github.com/athoune/perquisition/internal/observability"
)

// The EnvironmentFiles a Debian installation can hand the agent. Both are
// shell-style assignment files, and both are read for their variable *names*
// only: a name is enough to say that a key's effective value came from the
// environment, which is the fact §6.30's `overrides[]` exists for. The value is
// never copied into a string this program keeps.
var environmentFiles = []string{
	// The packaged unit's own file since Agent 7.45: systemd reads it as an
	// EnvironmentFile, which is exactly why `in_force` cannot be certified
	// (§6.1 refuses ExecStart, and this file changes what the daemon loads).
	"/etc/datadog-agent/environment",
	// The Debian packaging convention an operator edits to drop the API key on
	// the host instead of in datadog.yaml.
	"/etc/default/datadog-agent",
}

// envFile is one assignment file, reduced to its names. `hasValue` is a boolean
// derived from the value, never the value itself.
type envFile struct {
	path     string
	realpath string
	names    map[string]bool
	// malformed counts the lines that were neither an assignment nor a comment.
	// They carry no name, so they are a detail on the row and not a gap.
	malformed int
}

// envBinding is one documented `DD_*` variable this grammar knows, and the
// dotted key it overrides. The list is closed and sorted: a key we do not model
// cannot produce an override, and the order makes two runs agree.
type envBinding struct {
	key  string
	vars []string
}

var envBindings = []envBinding{
	{key: "api_key", vars: []string{"DD_API_KEY"}},
	{key: "apm_config.apm_dd_url", vars: []string{"DD_APM_DD_URL"}},
	{key: "apm_config.enabled", vars: []string{"DD_APM_ENABLED"}},
	// The Agent documents both spellings for this one.
	{key: "apm_config.receiver_port", vars: []string{"DD_APM_RECEIVER_PORT", "DD_RECEIVER_PORT"}},
	{key: "apm_config.receiver_socket", vars: []string{"DD_APM_RECEIVER_SOCKET"}},
	{key: "cmd_port", vars: []string{"DD_CMD_PORT"}},
	{key: "confd_path", vars: []string{"DD_CONFD_PATH"}},
	{key: "dogstatsd_port", vars: []string{"DD_DOGSTATSD_PORT"}},
	{key: "logs_config.container_collect_all", vars: []string{"DD_LOGS_CONFIG_CONTAINER_COLLECT_ALL"}},
	{key: "logs_config.force_use_http", vars: []string{"DD_LOGS_CONFIG_FORCE_USE_HTTP"}},
	{key: "logs_config.logs_dd_url", vars: []string{"DD_LOGS_CONFIG_LOGS_DD_URL"}},
	{key: "logs_config.logs_no_ssl", vars: []string{"DD_LOGS_CONFIG_LOGS_NO_SSL"}},
	{key: "logs_enabled", vars: []string{"DD_LOGS_ENABLED"}},
	{key: "process_config.process_collection.enabled", vars: []string{"DD_PROCESS_CONFIG_PROCESS_COLLECTION_ENABLED"}},
	{key: "remote_configuration.enabled", vars: []string{"DD_REMOTE_CONFIGURATION_ENABLED"}},
	{key: "remote_updates", vars: []string{"DD_REMOTE_UPDATES"}},
	{key: "site", vars: []string{"DD_SITE"}},
}

// readEnvironment reads both assignment files. They are read through the root
// and bounded like every other read, but they are counted in the `environment`
// family, not as configuration files: they are not what the instance was
// configured from, they are what overrode it (§6.30's `sources[]` split).
func (r *run) readEnvironment() {
	for _, p := range environmentFiles {
		data, truncated, err := r.scope.Root().ReadFileLimited(p, r.scope.Budget().MaxConfigBytes)
		if err != nil {
			r.scope.RecordAs(observability.SourceEnvironment, p, observability.OutcomeOf(err), "")
			continue
		}
		real := r.realpathOf(p)
		if r.seenFiles[real] {
			continue
		}
		r.seenFiles[real] = true

		file := parseEnvironment(p, real, string(data))
		detail := file.detail()
		if truncated {
			// A tail we did not read may set a variable we then report as unset:
			// that is our cap, and it is named as ours (AGENTS.md rule 8).
			r.scope.BudgetExceeded()
			r.scope.RecordAs(observability.SourceEnvironment, p, observability.OutcomeUnparsable,
				fmt.Sprintf("truncated at max_config_bytes=%d bytes (our budget): a variable set in the tail is unknown",
					r.scope.Budget().MaxConfigBytes))
		} else {
			r.scope.RecordAs(observability.SourceEnvironment, p, observability.OutcomeRead, detail)
		}
		r.env = append(r.env, file)
	}
	r.logsEnvSet = r.envVarPresent("logs_enabled")
}

// detail is the source row's sentence. It names the variables the file sets that
// this grammar models — names, never values — and counts the rest, so a reader
// can tell "the file sets nothing this model publishes" from "the file is
// silent". The list is bounded by the closed binding table; a file's other names
// are counted, never concatenated, because a detail is not a dump.
func (f envFile) detail() string {
	bound := map[string]bool{}
	var modelled []string
	for _, b := range envBindings {
		for _, name := range b.vars {
			bound[name] = true
			if _, ok := f.names[name]; ok {
				modelled = append(modelled, name)
				break
			}
		}
	}
	sort.Strings(modelled)
	others := 0
	for name := range f.names {
		if !bound[name] {
			others++
		}
	}

	parts := make([]string, 0, 3)
	if len(modelled) > 0 {
		parts = append(parts, "sets "+strings.Join(modelled, ", "))
	}
	if others > 0 {
		parts = append(parts, fmt.Sprintf("%d other variable(s) set, not modelled by this grammar", others))
	}
	if f.malformed > 0 {
		parts = append(parts, fmt.Sprintf(
			"%d line(s) were neither an assignment nor a comment and were skipped", f.malformed))
	}
	return strings.Join(parts, "; ")
}

// parseEnvironment reads shell-style assignments. `export NAME=value` and a
// backslash-newline continuation are honoured because systemd honours them; the
// value is reduced to "is it empty" and never stored.
func parseEnvironment(path, realpath, data string) envFile {
	f := envFile{path: path, realpath: realpath, names: map[string]bool{}}
	for _, logical := range logicalLines(data) {
		line := strings.TrimSpace(logical)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			f.malformed++
			continue
		}
		name := strings.TrimSpace(line[:eq])
		if !envName(name) {
			f.malformed++
			continue
		}
		f.names[name] = strings.TrimSpace(line[eq+1:]) != ""
	}
	return f
}

// logicalLines joins the physical lines a backslash continues. It is bounded by
// the read: the caller already capped the bytes.
func logicalLines(data string) []string {
	physical := strings.Split(data, "\n")
	out := make([]string, 0, len(physical))
	var current strings.Builder
	for _, line := range physical {
		trimmed := strings.TrimRight(line, " \t\r")
		if strings.HasSuffix(trimmed, "\\") {
			current.WriteString(strings.TrimSuffix(trimmed, "\\"))
			continue
		}
		current.WriteString(line)
		out = append(out, current.String())
		current.Reset()
	}
	if current.Len() > 0 {
		out = append(out, current.String())
	}
	return out
}

// envVar returns the first variable of a binding that an EnvironmentFile sets,
// the file it came from, and whether its value is non-empty. The ladder order is
// the EnvironmentFile order: a variable set in the unit's own file is the one we
// name.
func (r *run) envVar(key string) (name, from string, hasValue bool) {
	binding, ok := bindingOf(key)
	if !ok {
		return "", "", false
	}
	for _, file := range r.env {
		for _, candidate := range binding.vars {
			if has, found := file.names[candidate]; found {
				return candidate, file.path, has
			}
		}
	}
	return "", "", false
}

func (r *run) envVarPresent(key string) bool {
	name, _, _ := r.envVar(key)
	return name != ""
}

// overridden reports whether a documented variable of this key is set, in which
// case the YAML's value must not be published: the file lost, and the winner is
// not readable.
func (r *run) overridden(key string) bool { return r.envVarPresent(key) }

func bindingOf(key string) (envBinding, bool) {
	for _, b := range envBindings {
		if b.key == key {
			return b, true
		}
	}
	return envBinding{}, false
}

// publishOverrides emits one row per documented binding whose variable is set:
// the effective value came from the environment, and the YAML's declaration (if
// any) is what it overrode. The value is published as a reference, never as a
// value — its kind is `env` and its `ref` is the variable's name.
//
// The `agent` field is filled here because the platform's assembly appends
// `inst.Overrides` without stamping the owning id, unlike `inputs[]` and
// `outputs[]` (internal/observability/collect.go). The formula is the platform's
// own, so a fix there wins: this line then writes the same value twice.
func (r *run) publishOverrides() {
	agent := r.inst.Engine + ":" + r.inst.Name
	for _, b := range envBindings {
		name, from, _ := r.envVar(b.key)
		if name == "" {
			continue
		}
		row := observability.Override{
			Agent: agent,
			Key:   b.key,
			From:  "environment:" + observability.RelativePath(from),
			Value: observability.Reference{
				Kind: observability.RefEnv,
				Ref:  observability.Ptr(name),
			},
		}
		if r.agent != nil {
			if p := r.agent.declaringFile(b.key); p != "" {
				row.Ignored = observability.Ptr("file:" + observability.RelativePath(p))
			}
		}
		if !r.room() {
			return
		}
		r.inst.Overrides = append(r.inst.Overrides, row)
	}
}

// declaringFile answers whether datadog.yaml writes this dotted key, which is
// what the override displaced. A key nobody wrote has no `ignored` row: there
// was no declaration to lose.
func (v *agentValues) declaringFile(key string) string {
	parts := strings.Split(key, ".")
	m := v.m
	for i, part := range parts {
		n, ok := m[part]
		if !ok {
			return ""
		}
		if i == len(parts)-1 {
			return v.path
		}
		child, err := mappingOf(n)
		if err != nil {
			return ""
		}
		m = child
	}
	return ""
}
