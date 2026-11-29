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
