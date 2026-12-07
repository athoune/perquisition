package consul

import (
	"strings"
	"testing"
)

// TestHCLSubset pins every construct the reader claims to support. A construct
// that stops working is a file that stops being parsed, which is exactly the
// kind of change a table makes visible.
func TestHCLSubset(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want func(t *testing.T, o obj)
	}{
		{
			name: "assignments",
			src:  "datacenter = \"dc1\"\nserver = true\nbootstrap_expect = 3\nratio = 0.5\nnone = null\nbare = aws\n",
			want: func(t *testing.T, o obj) {
				scalars, _, _ := flatten(o)
				want := map[string]string{
					"datacenter": "dc1", "server": "true", "bootstrap_expect": "3",
					"ratio": "0.5", "bare": "aws",
				}
				for k, v := range want {
					if scalars[k] != v {
						t.Errorf("%s = %q, want %q", k, scalars[k], v)
					}
				}
				if _, present := scalars["none"]; present {
					t.Error("a null declared a value")
				}
			},
		},
		{
			name: "blocks and nesting",
			src:  "ports {\n  http = 8500\n  dns = 8600\n}\ntls {\n  defaults {\n    ca_file = \"/ca.crt\"\n  }\n}\n",
			want: func(t *testing.T, o obj) {
				scalars, _, _ := flatten(o)
				if scalars["ports.http"] != "8500" || scalars["tls.defaults.ca_file"] != "/ca.crt" {
					t.Errorf("flatten = %v", scalars)
				}
			},
		},
		{
			name: "dotted keys read as nesting",
			src:  "tls.defaults.ca_file = \"/ca.crt\"\n",
			want: func(t *testing.T, o obj) {
				scalars, _, _ := flatten(o)
				if scalars["tls.defaults.ca_file"] != "/ca.crt" {
					t.Errorf("flatten = %v", scalars)
				}
			},
		},
		{
			name: "object literals and lists",
			src:  "meta = { team = \"core\", \"quoted.key\" = 1 }\nretry_join = [\"a\", \"b\",]\n",
			want: func(t *testing.T, o obj) {
				scalars, lists, _ := flatten(o)
				if scalars["meta.team"] != "core" || scalars["meta.quoted.key"] != "1" {
					t.Errorf("scalars = %v", scalars)
				}
				if strings.Join(lists["retry_join"], ",") != "a,b" {
					t.Errorf("retry_join = %v", lists["retry_join"])
				}
			},
		},
		{
			name: "repeated blocks accumulate",
			src:  "service {\n  name = \"a\"\n}\nservice {\n  name = \"b\"\n}\n",
			want: func(t *testing.T, o obj) {
				if len(o["service"]) != 2 {
					t.Fatalf("service occurrences = %d, want 2", len(o["service"]))
				}
			},
		},
		{
			name: "comments",
			src:  "# hash\n// slash\n/* block\n   comment */\ndatacenter = \"dc1\" # trailing\n",
			want: func(t *testing.T, o obj) {
				scalars, _, _ := flatten(o)
				if scalars["datacenter"] != "dc1" {
					t.Errorf("datacenter = %q", scalars["datacenter"])
				}
			},
		},
		{
			name: "escapes and interpolation",
			src:  "value = \"a\\\"b\\\\c\\n${var.x} %{ if true }y%{ endif }\"\n",
			want: func(t *testing.T, o obj) {
				scalars, _, _ := flatten(o)
				want := "a\"b\\c\n${var.x} %{ if true }y%{ endif }"
				if scalars["value"] != want {
					t.Errorf("value = %q, want %q", scalars["value"], want)
				}
				if strings.Contains(scalars["value"], "var.x ") {
					t.Error("a template was expanded")
				}
			},
		},
		{
			name: "heredocs",
			src:  "cert = <<EOF\nline one\nline two\nEOF\nother = <<-END\n  indented\n  body\nEND\n",
			want: func(t *testing.T, o obj) {
				scalars, _, _ := flatten(o)
				if scalars["cert"] != "line one\nline two" {
					t.Errorf("cert = %q", scalars["cert"])
				}
				if scalars["other"] != "indented\nbody" {
					t.Errorf("other = %q", scalars["other"])
				}
			},
		},
		{
			name: "durations stay strings",
			src:  "interval = 10s\nttl = 24h\nport = 8500\nnegative = -1\n",
			want: func(t *testing.T, o obj) {
				scalars, _, _ := flatten(o)
				if scalars["interval"] != "10s" || scalars["ttl"] != "24h" {
					t.Errorf("durations = %q / %q", scalars["interval"], scalars["ttl"])
				}
				if scalars["port"] != "8500" || scalars["negative"] != "-1" {
					t.Errorf("numbers = %q / %q", scalars["port"], scalars["negative"])
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o, err := parseHCL([]byte(tc.src))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			tc.want(t, o)
		})
	}
}

// TestHCLRefusals pins the other half of the contract: a construct outside the
// subset is refused with a line, never half-parsed. A parser that silently
// stops at the unknown construct publishes the declarations it happened to read
// before it, which is how a collector invents a service the host never
// registered.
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
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseHCL([]byte(tc.src))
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
// integers and refuses a top-level array — consul's config file is an object.
func TestJSONShape(t *testing.T) {
	o, err := parseJSON([]byte(`{"server": true, "ports": {"http": 8501}, "tags": ["a"]}`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	scalars, lists, _ := flatten(o)
	if scalars["ports.http"] != "8501" || scalars["server"] != "true" {
		t.Errorf("flatten = %v", scalars)
	}
	if strings.Join(lists["tags"], ",") != "a" {
		t.Errorf("tags = %v", lists["tags"])
	}

	if _, err := parseJSON([]byte(`[{"name": "x"}]`)); err == nil {
		t.Fatal("a top-level array parsed, want a refusal")
	}
	if _, err := parseJSON([]byte(`{"a": 1} {"b": 2}`)); err == nil {
		t.Fatal("two documents parsed, want a refusal")
	}
}
