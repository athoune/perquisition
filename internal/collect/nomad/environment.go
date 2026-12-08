// The packaged unit's EnvironmentFile: variable NAMES, never values.
//
// Nomad documents no environment override for agent settings — the one it names is
// the Enterprise licence, `NOMAD_LICENSE`/`NOMAD_LICENSE_PATH` — so this file is
// the agent process's environment, consumed by drivers and credential helpers,
// and it is where an operator puts `AWS_*`. Its refusal is a row with its own
// outcome and never a `partial`: the declaration is complete without it.
package nomad

import (
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strings"
)

// envName is the shape systemd accepts for an EnvironmentFile assignment.
var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func (s *scan) scanEnvironment() {
	path := s.cfg.EnvFile
	s.environment = environment{Path: path, Outcome: outcomeAbsent, Names: []string{}}
	if path == "" {
		return
	}

	raw, truncated, err := s.root.ReadFileLimited(path, s.cfg.Budget.MaxConfigBytes)
	if err != nil {
		switch {
		case errors.Is(err, fs.ErrNotExist):
			s.addSource(path, outcomeAbsent, "")
		case errors.Is(err, fs.ErrPermission):
			s.environment.Outcome = outcomeDenied
			s.addSource(path, outcomeDenied, "")
		default:
			s.environment.Outcome = outcomeUnparsable
			s.addSource(path, outcomeUnparsable, err.Error())
		}
		return
	}
	if truncated {
		s.environment.Outcome = outcomeUnparsable
		s.addSource(path, outcomeUnparsable, "cut by our size cap")
		s.budget = append(s.budget, fmt.Sprintf(
			"%s exceeded our %d-byte read cap and was not parsed", path, s.cfg.Budget.MaxConfigBytes))
		return
	}

	names, err := envNames(raw)
	if err != nil {
		s.environment.Outcome = outcomeUnparsable
		s.addSource(path, outcomeUnparsable, err.Error())
		return
	}
	s.environment.Names = names
	s.environment.Outcome = outcomeRead
	s.addSource(path, outcomeRead, fmt.Sprintf("%d variable(s)", len(names)))
}

// envNames returns the assignment names, sorted and deduplicated. The values are
// discarded on the line itself: this function never builds a map of them, so no
// later edit can publish one by accident.
func envNames(raw []byte) ([]string, error) {
	seen := map[string]bool{}
	for i, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			return nil, fmt.Errorf("line %d: not a NAME=value assignment", i+1)
		}
		name := strings.TrimSpace(line[:eq])
		if !envName.MatchString(name) {
			return nil, fmt.Errorf("line %d: %q is not a variable name", i+1, name)
		}
		seen[name] = true
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)
	return names, nil
}
