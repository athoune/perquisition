package config

import (
	"strings"
	"testing"
)

func TestEmbeddedConfigLoadsAndValidates(t *testing.T) {
	k, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(k.Exec.Path) == 0 {
		t.Fatal("exec.path is empty")
	}
	if k.Exec.Timeout.Std() <= 0 {
		t.Fatal("exec.timeout must be positive")
	}
	if k.Ansible.Scan.MaxFiles <= 0 {
		t.Fatal("ansible.scan.max_files must be positive")
	}
	if k.Network.WellKnownPorts[22] != "ssh" {
		t.Fatalf("port 22 = %q", k.Network.WellKnownPorts[22])
	}
}

func TestVhostsLadderIsConfigured(t *testing.T) {
	k, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	v := k.Vhosts.Budget
	if len(k.Vhosts.Nginx.Main) == 0 || k.Vhosts.Nginx.Main[0] != "/etc/nginx/nginx.conf" {
		t.Fatalf("vhosts.nginx.main = %v", k.Vhosts.Nginx.Main)
	}
	for name, val := range map[string]int{
		"max_config_files":  v.MaxConfigFiles,
		"max_include_depth": v.MaxIncludeDepth,
		"max_declarations":  v.MaxDeclarations,
		"max_glob_matches":  v.MaxGlobMatches,
	} {
		if val <= 0 {
			t.Fatalf("vhosts.budget.%s = %d, want positive", name, val)
		}
	}
	if v.MaxConfigBytes <= 0 {
		t.Fatalf("vhosts.budget.max_config_bytes = %d", v.MaxConfigBytes)
	}
}

func TestSHA256IsStableAndNotPlaceholder(t *testing.T) {
	a, b := SHA256(), SHA256()
	if a != b {
		t.Fatal("config hash is not stable")
	}
	if len(a) != 64 || strings.Trim(a, "0123456789abcdef") != "" {
		t.Fatalf("not a hex sha256: %q", a)
	}
	if !strings.Contains(string(Raw()), "version: 1") {
		t.Fatal("embedded blob does not look like keywords.yaml")
	}
}

// TestSupervisorsMarkersAreValidated pins the marker block's closed
// vocabularies and its path rules (SPECS.md §6.19): a config that would publish
// less than it claims must fail at load, not at 3 a.m.
func TestSupervisorsMarkersAreValidated(t *testing.T) {
	base := func(t *testing.T) Supervisors {
		t.Helper()
		k, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		s := k.Supervisors
		// Copy every slice the cases mutate: the loaded config is a package
		// global and a mutation would leak into the next case.
		s.Markers.Paths = append([]MarkerPath(nil), s.Markers.Paths...)
		s.Markers.Tmux.Dirs = append([]string(nil), s.Markers.Tmux.Dirs...)
		s.Markers.Screen.Dirs = append([]string(nil), s.Markers.Screen.Dirs...)
		return s
	}

	t.Run("the embedded block is valid", func(t *testing.T) {
		s := base(t)
		if err := s.validate(); err != nil {
			t.Fatalf("embedded supervisors block: %v", err)
		}
	})

	cases := []struct {
		name   string
		mutate func(*Supervisors)
		want   string
	}{
		{
			name:   "no path at all",
			mutate: func(s *Supervisors) { s.Markers.Paths = nil },
			want:   "markers.paths is empty",
		},
		{
			name: "a supervisor no collector answers",
			mutate: func(s *Supervisors) {
				s.Markers.Paths = append(s.Markers.Paths, MarkerPath{Supervisor: "circus", Path: "/run/circus.pid", Kind: "pidfile"})
			},
			want: "markers.paths[",
		},
		{
			name: "a marker kind Phase 2 cannot branch on",
			mutate: func(s *Supervisors) {
				s.Markers.Paths[0].Kind = "sentinel"
			},
			want: "kind = \"sentinel\"",
		},
		{
			name: "a relative path (would read the operator's disk)",
			mutate: func(s *Supervisors) {
				s.Markers.Paths[0].Path = "run/supervisord.pid"
			},
			want: "want an absolute path",
		},
		{
			name: "the same marker twice",
			mutate: func(s *Supervisors) {
				s.Markers.Paths = append(s.Markers.Paths, s.Markers.Paths[0])
			},
			want: "repeats",
		},
		{
			name:   "a session ladder with no directory",
			mutate: func(s *Supervisors) { s.Markers.Tmux.Dirs = nil },
			want:   "markers.tmux.dirs is empty",
		},
		{
			name:   "a session ladder with no bound",
			mutate: func(s *Supervisors) { s.Markers.Screen.MaxEntries = 0 },
			want:   "screen.max_entries must be positive",
		},
		{
			name:   "a prefix that is a path",
			mutate: func(s *Supervisors) { s.Markers.Tmux.DirPrefix = "tmp/tmux-" },
			want:   "dir_prefix",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := base(t)
			tc.mutate(&s)
			err := s.validate()
			if err == nil {
				t.Fatalf("validate accepted %s", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not name %q", err, tc.want)
			}
		})
	}
}
