package consul

import (
	"sort"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/hclconf"
)

// TestFlatten pins Consul's view of a parsed file: the two flattened maps the
// merge compares, and the three shapes that must not appear in them. The grammar
// itself is hclconf's contract (§6.27) and is tested there; what is Consul's, and
// therefore tested here, is that a declaration of a service is not mistaken for a
// setting and that a null is not mistaken for a value.
func TestFlatten(t *testing.T) {
	src := `
datacenter = "dc1"
none       = null
ports {
  http = 8500
  dns  = 8600
}
first  = "a"
first  = "b"
tags   = ["x", "y"]
routes = [{ name = "r" }]
service {
  name = "web"
}
telemetry {
  prometheus_retention_time = "24h"
}
`
	b, err := hclconf.ParseHCL([]byte(src))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	scalars, lists, complex := flatten(b)

	want := map[string]string{
		"datacenter":                          "dc1",
		"ports.http":                          "8500",
		"ports.dns":                           "8600",
		"first":                               "b", // the file's own rule: its last assignment wins
		"telemetry.prometheus_retention_time": "24h",
	}
	for k, v := range want {
		if scalars[k] != v {
			t.Errorf("%s = %q, want %q", k, scalars[k], v)
		}
	}
	if _, present := scalars["none"]; present {
		t.Error("a null declared a value")
	}
	for key := range scalars {
		if key == "service" || strings.HasPrefix(key, "service.") {
			t.Errorf("a service declaration leaked into the scalar merge as %q", key)
		}
	}

	if got := strings.Join(lists["tags"], ","); got != "x,y" {
		t.Errorf("tags = %q, want x,y", got)
	}
	sort.Strings(complex)
	if strings.Join(complex, ",") != "routes" {
		t.Errorf("complex = %v, want [routes]", complex)
	}
}
