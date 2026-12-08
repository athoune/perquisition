package hclconf

import (
	"strings"
	"testing"
)

// scalar reads one leaf by dotted path and fails when it is absent: a construct
// that stops parsing has to break the table below, not quietly disappear from
// it.
func scalar(t *testing.T, b Body, path ...string) string {
	t.Helper()
	if len(path) > 1 {
		ocs, ok := b[path[0]]
		if !ok || len(ocs) == 0 || ocs[0].Kind != KindObject {
			t.Fatalf("%q is not a block", path[0])
		}
		return scalar(t, ocs[0].Obj, path[1:]...)
	}
	ocs, ok := b[path[0]]
	if !ok || len(ocs) == 0 {
		t.Fatalf("%q is absent", path[0])
	}
	if ocs[len(ocs)-1].Kind != KindScalar {
		t.Fatalf("%q is not a scalar", path[0])
	}
	return ocs[len(ocs)-1].Scalar
}

// TestHCLSubset pins every construct the reader claims to support. A construct
// that stops working is a file that stops being parsed, which is exactly the
// kind of change a table makes visible.
func TestHCLSubset(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want func(t *testing.T, b Body)
	}{
		{
			name: "assignments",
			src:  "datacenter = \"dc1\"\nserver = true\nbootstrap_expect = 3\nratio = 0.5\nnone = null\nbare = aws\n",
			want: func(t *testing.T, b Body) {
				want := map[string]string{
					"datacenter": "dc1", "server": "true", "bootstrap_expect": "3",
					"ratio": "0.5", "bare": "aws",
				}
				for k, v := range want {
					if got := scalar(t, b, k); got != v {
						t.Errorf("%s = %q, want %q", k, got, v)
					}
				}
				if occs := b["none"]; len(occs) != 1 || occs[0].Kind != KindNull {
					t.Errorf("null = %v, want KindNull", occs)
				}
			},
		},
		{
			name: "blocks and nesting",
			src:  "ports {\n  http = 8500\n  dns = 8600\n}\ntls {\n  defaults {\n    ca_file = \"/ca.crt\"\n  }\n}\n",
			want: func(t *testing.T, b Body) {
				if got := scalar(t, b, "ports", "http"); got != "8500" {
					t.Errorf("ports.http = %q", got)
				}
				if got := scalar(t, b, "tls", "defaults", "ca_file"); got != "/ca.crt" {
					t.Errorf("tls.defaults.ca_file = %q", got)
				}
			},
		},
		{
			name: "a dotted key is kept whole",
			src:  "tls.defaults.ca_file = \"/ca.crt\"\n",
			want: func(t *testing.T, b Body) {
				// The reader does not split a bare dotted key into blocks; the
				// collector's dotted-path walk renders it. Pinned here so that
				// changing this shape is a decision, not a refactor.
				if got := scalar(t, b, "tls.defaults.ca_file"); got != "/ca.crt" {
					t.Errorf("tls.defaults.ca_file = %q", got)
				}
			},
		},
		{
			name: "object literals and lists",
			src:  "meta = { team = \"core\", \"quoted.key\" = 1 }\nretry_join = [\"a\", \"b\",]\n",
			want: func(t *testing.T, b Body) {
				if got := scalar(t, b, "meta", "team"); got != "core" {
					t.Errorf("meta.team = %q", got)
				}
				if got := scalar(t, b, "meta", "quoted.key"); got != "1" {
					t.Errorf("meta[quoted.key] = %q", got)
				}
				list := b["retry_join"]
				if len(list) != 1 || list[0].Kind != KindList || len(list[0].List) != 2 {
					t.Fatalf("retry_join = %v", list)
				}
				if list[0].List[0].Scalar != "a" || list[0].List[1].Scalar != "b" {
					t.Errorf("retry_join = %v", list[0].List)
				}
			},
		},
		{
			name: "repeated blocks accumulate",
			src:  "service {\n  name = \"a\"\n}\nservice {\n  name = \"b\"\n}\n",
			want: func(t *testing.T, b Body) {
				if len(b["service"]) != 2 {
					t.Fatalf("service occurrences = %d, want 2", len(b["service"]))
				}
			},
		},
		{
			name: "labelled blocks keep their labels",
			src:  "plugin \"docker\" {\n  config {\n    allow_privileged = true\n  }\n}\nhost_volume \"certs\" {\n  path = \"/etc/ssl/certs\"\n}\n",
			want: func(t *testing.T, b Body) {
				plugins := b["plugin"]
				if len(plugins) != 1 || plugins[0].Kind != KindObject {
					t.Fatalf("plugin = %+v", plugins)
				}
				if len(plugins[0].Labels) != 1 || plugins[0].Labels[0] != "docker" {
					t.Fatalf("plugin labels = %v", plugins[0].Labels)
				}
				if got := scalar(t, plugins[0].Obj, "config", "allow_privileged"); got != "true" {
					t.Errorf("plugin.docker.config.allow_privileged = %q", got)
				}
				vols := b["host_volume"]
				if len(vols) != 1 || len(vols[0].Labels) != 1 || vols[0].Labels[0] != "certs" {
					t.Fatalf("host_volume = %+v", vols)
				}
			},
		},
		{
			name: "repeated labelled blocks are two declarations",
			src:  "plugin \"docker\" {\n  config {\n    x = 1\n  }\n}\nplugin \"raw_exec\" {\n  config {\n    enabled = true\n  }\n}\n",
			want: func(t *testing.T, b Body) {
				plugins := b["plugin"]
				if len(plugins) != 2 {
					t.Fatalf("plugin occurrences = %d, want 2", len(plugins))
				}
				if plugins[0].Labels[0] != "docker" || plugins[1].Labels[0] != "raw_exec" {
					t.Errorf("labels = %v / %v", plugins[0].Labels, plugins[1].Labels)
				}
			},
		},
		{
			name: "several labels on one block",
			src:  "job \"group\" \"task\" {\n  count = 1\n}\n",
			want: func(t *testing.T, b Body) {
				jobs := b["job"]
				if len(jobs) != 1 || len(jobs[0].Labels) != 2 {
					t.Fatalf("job = %+v", jobs)
				}
				if jobs[0].Labels[0] != "group" || jobs[0].Labels[1] != "task" {
					t.Errorf("labels = %v", jobs[0].Labels)
				}
				if got := scalar(t, jobs[0].Obj, "count"); got != "1" {
					t.Errorf("job.count = %q", got)
				}
			},
		},
		{
			name: "comments",
			src:  "# hash\n// slash\n/* block\n   comment */\ndatacenter = \"dc1\" # trailing\n",
			want: func(t *testing.T, b Body) {
				if got := scalar(t, b, "datacenter"); got != "dc1" {
					t.Errorf("datacenter = %q", got)
				}
			},
		},
		{
			name: "escapes and interpolation",
			src:  "value = \"a\\\"b\\\\c\\n${var.x} %{ if true }y%{ endif }\"\n",
			want: func(t *testing.T, b Body) {
				want := "a\"b\\c\n${var.x} %{ if true }y%{ endif }"
				got := scalar(t, b, "value")
				if got != want {
					t.Errorf("value = %q, want %q", got, want)
				}
				if strings.Contains(got, "var.x ") {
					t.Error("a template was expanded")
				}
			},
		},
		{
			name: "heredocs",
			src:  "cert = <<EOF\nline one\nline two\nEOF\nother = <<-END\n  indented\n  body\nEND\n",
			want: func(t *testing.T, b Body) {
				if got := scalar(t, b, "cert"); got != "line one\nline two" {
					t.Errorf("cert = %q", got)
				}
				if got := scalar(t, b, "other"); got != "indented\nbody" {
					t.Errorf("other = %q", got)
				}
			},
		},
		{
			name: "durations stay strings",
			src:  "interval = 10s\nttl = 24h\nport = 8500\nnegative = -1\n",
			want: func(t *testing.T, b Body) {
				if got := scalar(t, b, "interval"); got != "10s" {
					t.Errorf("interval = %q", got)
				}
				if got := scalar(t, b, "ttl"); got != "24h" {
					t.Errorf("ttl = %q", got)
				}
				if got := scalar(t, b, "port"); got != "8500" {
					t.Errorf("port = %q", got)
				}
				if got := scalar(t, b, "negative"); got != "-1" {
					t.Errorf("negative = %q", got)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := ParseHCL([]byte(tc.src))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			tc.want(t, b)
		})
	}
}

// TestHCLRefusals pins the other half of the contract: a construct outside the
// subset is refused with a line, never half-parsed. A parser that silently stops
// at the unknown construct publishes the declarations it happened to read before
// it, which is how a collector invents a declaration the host never made.
func TestHCLRefusals(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want string // a substring of the error
	}{
		{"unterminated string", "a = \"oops\n", "unterminated string"},
		{"unknown escape", "a = \"x\\q\"\n", "unknown escape"},
		{"key without value", "key\n", "has no value"},
		{"block in object literal", "a = { b { c = 1 } }\n", "no blocks"},
		{"list without comma", "a = [1 2]\n", "separated by commas"},
		{"function call", "a = upper(\"x\")\n", "expected"},
		{"unclosed block", "service {\n  name = \"a\"\n", "unexpected end of file"},
		{"unclosed heredoc", "a = <<EOF\nbody\n", "not closed"},
		{"malformed number", "a = 1.2.3\n", "starts like a number"},
		{"bare label", "a label {\n  x = 1\n}\n", "must be quoted"},
		{"label without a block", "a \"x\" = 1\n", "has no body"},
		{"unterminated label", "a \"x {\n", "unterminated string"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseHCL([]byte(tc.src))
			if err == nil {
				t.Fatal("parsed, want a refusal")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %q, want it to mention %q", err, tc.want)
			}
			if !strings.Contains(err.Error(), "line") {
				t.Errorf("error = %q, want the line number (a reader has to find it)", err)
			}
		})
	}
}

// TestJSONShape: the same tree, through encoding/json, keeps integers as
// integers and refuses a top-level array — an agent's config file is an object.
func TestJSONShape(t *testing.T) {
	b, err := ParseJSON([]byte(`{"server": true, "ports": {"http": 8501}, "tags": ["a"]}`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got := scalar(t, b, "server"); got != "true" {
		t.Errorf("server = %q", got)
	}
	if got := scalar(t, b, "ports", "http"); got != "8501" {
		t.Errorf("ports.http = %q", got)
	}
	if occs := b["tags"]; len(occs) != 1 || len(occs[0].List) != 1 || occs[0].List[0].Scalar != "a" {
		t.Errorf("tags = %v", occs)
	}
	// JSON has no labels: a block read from it carries none, which is how a
	// collector tells the two grammars apart without looking at the filename.
	if occs := b["ports"]; len(occs) != 1 || occs[0].Labels != nil {
		t.Errorf("ports labels = %v, want nil", occs[0].Labels)
	}

	if _, err := ParseJSON([]byte(`[{"name": "x"}]`)); err == nil {
		t.Fatal("a top-level array parsed, want a refusal")
	}
	if _, err := ParseJSON([]byte(`{"a": 1} {"b": 2}`)); err == nil {
		t.Fatal("two documents parsed, want a refusal")
	}
}

// TestParseDispatch pins the extension rule the agents share: `.json` is JSON,
// everything else is HCL, and Format names the grammar that answered.
func TestParseDispatch(t *testing.T) {
	for _, path := range []string{"/etc/nomad.d/nomad.hcl", "/etc/consul.d/10-common", "/etc/vault.d/vault.hcl"} {
		b, err := Parse(path, []byte("a = \"b\"\n"))
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if got := scalar(t, b, "a"); got != "b" {
			t.Errorf("%s: a = %q", path, got)
		}
		if Format(path) != "hcl" {
			t.Errorf("%s: format = %q, want hcl", path, Format(path))
		}
	}
	b, err := Parse("/etc/consul.json", []byte(`{"a": "b"}`))
	if err != nil {
		t.Fatalf("json: %v", err)
	}
	if got := scalar(t, b, "a"); got != "b" {
		t.Errorf("json: a = %q", got)
	}
	if Format("/etc/consul.json") != "json" {
		t.Errorf("format = %q, want json", Format("/etc/consul.json"))
	}
}
