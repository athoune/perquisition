package apache

import (
	"testing"

	"github.com/athoune/perquisition/internal/vhosts"
)

// The grammar is the risky part of this parser: apache has no terminator, a
// comment rule that depends on quoting, and an argument syntax that is not
// shell quoting. These tests pin it directly, so a regression is caught by a
// table instead of by a fixture that happens to stop matching.

func TestSplitArgs(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{`a b c`, []string{"a", "b", "c"}},
		{`  spaced   out  `, []string{"spaced", "out"}},
		{`"quoted value" next`, []string{"quoted value", "next"}},
		{`Header set X "#data"`, []string{"Header", "set", "X", "#data"}},
		{`"unterminated`, []string{"unterminated"}},
		{`"" empty`, []string{"", "empty"}},
		{`a\ b`, []string{"a b"}},
		{`tab	separated`, []string{"tab", "separated"}},
		{``, nil},
	}
	for _, c := range cases {
		got := splitArgs(c.in)
		if len(got) != len(c.want) {
			t.Fatalf("splitArgs(%q) = %q, want %q", c.in, got, c.want)
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Fatalf("splitArgs(%q)[%d] = %q, want %q", c.in, i, got[i], c.want[i])
			}
		}
	}
}

func TestStripComment(t *testing.T) {
	cases := map[string]string{
		"Directive arg # trailing comment": "Directive arg ",
		`Header set X "#notacomment"`:      `Header set X "#notacomment"`,
		"# whole line":                     "",
		// Apache reads # as a comment start outside quotes: a URL fragment must
		// be quoted to survive, and the parser matches apache here.
		`ProxyPass / http://h/#fragment`:        `ProxyPass / http://h/`,
		`RewriteRule ^/a\#b$ /c # real comment`: `RewriteRule ^/a\#b$ /c `,
	}
	for in, want := range cases {
		if got := stripComment(in); got != want {
			t.Fatalf("stripComment(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseConfigSectionsAndContinuation(t *testing.T) {
	nodes, err := parseConfig([]string{
		"# a comment",
		`<VirtualHost *:80>`,
		"\tServerName app.example.com",
		"\tProxyPass /api http://127.0.0.1:3000/api \\",
		"\t\tretry=0",
		"</VirtualHost>",
	})
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if len(nodes) != 1 || !nodes[0].Section || nodes[0].Name != "virtualhost" {
		t.Fatalf("nodes = %+v", nodes)
	}
	if nodes[0].Line != 2 {
		t.Fatalf("section line = %d, want 2", nodes[0].Line)
	}
	if len(nodes[0].Children) != 2 {
		t.Fatalf("children = %+v", nodes[0].Children)
	}
	// The continuation is one directive, and its line is the first one.
	pp := nodes[0].Children[1]
	if pp.Name != "proxypass" || pp.Line != 4 {
		t.Fatalf("continued directive = %+v", pp)
	}
	if len(pp.Args) != 3 || pp.Args[2] != "retry=0" {
		t.Fatalf("continued args = %q", pp.Args)
	}
}

func TestParseConfigKeepsWhatItUnderstood(t *testing.T) {
	nodes, err := parseConfig([]string{
		"Listen 80",
		"</VirtualHost>",
	})
	if err == nil {
		t.Fatal("an unmatched close must be an error")
	}
	if len(nodes) != 1 {
		t.Fatalf("nodes before the error were discarded: %+v", nodes)
	}
	if _, err := parseConfig([]string{"<VirtualHost *:80>", "ServerName a"}); err == nil {
		t.Fatal("an unclosed section must be an error")
	}
	if _, err := parseConfig([]string{"<IfModule a>", "</IfModule>"}); err != nil {
		t.Fatalf("a balanced section must parse: %v", err)
	}
}

func TestMinTLSVersion(t *testing.T) {
	cases := []struct {
		args []string
		want *string
	}{
		{[]string{"-all", "+TLSv1.2", "+TLSv1.3"}, vhosts.Ptr("TLSv1.2")},
		{[]string{"-all", "+TLSv1.3"}, vhosts.Ptr("TLSv1.3")},
		// Without -all the base set is the build's: adding a version is not a
		// floor, so this publishes null rather than a guess.
		{[]string{"+TLSv1.3", "+TLSv1.2"}, nil},
		// A bare `all` and any deny-list depend on what the build enables.
		{[]string{"all", "-SSLv3", "-TLSv1"}, nil},
		{[]string{"-SSLv3"}, nil},
		{[]string{"-all"}, nil},
		{[]string{"-all", "+SSLv3"}, nil},
		{nil, nil},
	}
	for _, c := range cases {
		got := minTLSVersion(c.args)
		if (got == nil) != (c.want == nil) {
			t.Fatalf("minTLSVersion(%q) = %v, want %v", c.args, got, c.want)
		}
		if got != nil && *got != *c.want {
			t.Fatalf("minTLSVersion(%q) = %q, want %q", c.args, *got, *c.want)
		}
	}
}

func TestParseListenToken(t *testing.T) {
	cases := []struct {
		tok        string
		addr, sock string
		port       int // -1 for null
	}{
		{"*:80", "*", "", 80},
		{"[::]:443", "*", "", 443},
		{"_default_:443", "*", "", 443},
		{"80", "*", "", 80},
		{"443", "*", "", 443},
		{"example.com:8080", "example.com", "", 8080},
		{"127.0.0.1:8081", "127.0.0.1", "", 8081},
		{"/run/apache.sock", "", "unix:/run/apache.sock", -1},
		{"unix:/run/other.sock", "", "unix:/run/other.sock", -1},
		{"weird", "weird", "", -1},
	}
	for _, c := range cases {
		l := parseListenToken(c.tok, "tcp")
		if l.Address != c.addr {
			t.Fatalf("%s: address = %q, want %q", c.tok, l.Address, c.addr)
		}
		got := -1
		if l.Port != nil {
			got = *l.Port
		}
		if got != c.port {
			t.Fatalf("%s: port = %d, want %d", c.tok, got, c.port)
		}
		sock := ""
		if l.Socket != nil {
			sock = *l.Socket
		}
		if sock != c.sock {
			t.Fatalf("%s: socket = %q, want %q", c.tok, sock, c.sock)
		}
		if l.Raw != c.tok {
			t.Fatalf("%s: raw = %q", c.tok, l.Raw)
		}
	}
}

func TestRedactUserinfo(t *testing.T) {
	cases := []struct {
		in, out string
		had     bool
	}{
		{"http://user:pass@127.0.0.1:3000/api", "http://REDACTED@127.0.0.1:3000/api", true},
		{"http://app:8080/api", "http://app:8080/api", false},
		{"http://example.com/path@with@at", "", false},
		{"balancer://mycluster", "balancer://mycluster", false},
	}
	for _, c := range cases {
		got, had := redactUserinfo(c.in)
		if had != c.had {
			t.Fatalf("redactUserinfo(%q) had = %v, want %v", c.in, had, c.had)
		}
		if c.had && got != c.out {
			t.Fatalf("redactUserinfo(%q) = %q, want %q", c.in, got, c.out)
		}
		if !c.had && got != c.in {
			t.Fatalf("redactUserinfo(%q) changed a credential-free target to %q", c.in, got)
		}
	}
}
