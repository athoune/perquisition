package tomlconf

import (
	"strconv"
	"strings"
	"testing"
)

// mustParse parses or fails with the error inline, which is what every case of
// the happy-path table wants.
func mustParse(t *testing.T, src string) Body {
	t.Helper()
	body, err := Parse([]byte(src))
	if err != nil {
		t.Fatalf("Parse: %v\nsource:\n%s", err, src)
	}
	return body
}

// vectorConfig is a trimmed Vector configuration in its native format: the
// reason this reader exists. `[sources.x]`, `[transforms.x]` and `[sinks.x]` are
// tables, `include` is a string array, `inputs` is a string array that names
// other declarations, and `[api]` is the agent's own endpoint.
const vectorConfig = `
# Vector's default configuration file.
data_dir = "/var/lib/vector"

[api]
enabled = true
address = "127.0.0.1:8686"

[sources.journal]
type = "journald"
include_units = ["ssh.service", "cron.service"]

[sources.app]
type = "file"
include = ["/var/log/app/*.log", "/var/log/app/**/*.log"]
exclude = ["/var/log/app/*.gz"]
read_from = "beginning"

[transforms.redact]
type = "remap"
inputs = ["sources.app"]
source = '''
  .message = redact(.message)
'''

[sinks.loki]
type = "loki"
inputs = ["transforms.redact", "sources.journal"]
endpoint = "http://loki.internal:3100"
encoding.codec = "json"

[sinks.loki.auth]
strategy = "basic"
user = "shipper"
password = "${LOKI_PASSWORD}"
`

func TestParseVectorCorpus(t *testing.T) {
	body := mustParse(t, vectorConfig)

	if s, ok := body.String("data_dir"); !ok || s != "/var/lib/vector" {
		t.Fatalf("data_dir = %q (%v), want /var/lib/vector", s, ok)
	}

	api, ok := body.Table("api")
	if !ok || len(api) != 1 {
		t.Fatalf("api = %v (%v), want one table", api, ok)
	}
	if addr, ok := api[0].String("address"); !ok || addr != "127.0.0.1:8686" {
		t.Fatalf("api.address = %q (%v)", addr, ok)
	}
	if on, ok := api[0].Bool("enabled"); !ok || !on {
		t.Fatalf("api.enabled = %v (%v), want true", on, ok)
	}

	sources, ok := body.Table("sources")
	if !ok || len(sources) != 1 {
		t.Fatalf("sources = %v (%v), want one table", sources, ok)
	}
	app, ok := sources[0].Table("app")
	if !ok || len(app) != 1 {
		t.Fatalf("sources.app = %v (%v)", app, ok)
	}
	include, ok := app[0].Strings("include")
	if !ok || len(include) != 2 || include[1] != "/var/log/app/**/*.log" {
		t.Fatalf("sources.app.include = %v (%v)", include, ok)
	}
	if from, ok := app[0].String("read_from"); !ok || from != "beginning" {
		t.Fatalf("read_from = %q (%v)", from, ok)
	}

	sinks, ok := body.Table("sinks")
	if !ok || len(sinks) != 1 {
		t.Fatalf("sinks = %v (%v)", sinks, ok)
	}
	loki, ok := sinks[0].Table("loki")
	if !ok || len(loki) != 1 {
		t.Fatalf("sinks.loki = %v (%v)", loki, ok)
	}
	inputs, ok := loki[0].Strings("inputs")
	if !ok || len(inputs) != 2 || inputs[0] != "transforms.redact" {
		t.Fatalf("sinks.loki.inputs = %v (%v)", inputs, ok)
	}

	// `encoding.codec = "json"` is a dotted key: it must read as a path, not as
	// one key whose name contains a dot.
	encoding, ok := loki[0].Table("encoding")
	if !ok || len(encoding) != 1 {
		t.Fatalf("sinks.loki.encoding = %v (%v)", encoding, ok)
	}
	if codec, ok := encoding[0].String("codec"); !ok || codec != "json" {
		t.Fatalf("encoding.codec = %q (%v)", codec, ok)
	}

	auth, ok := loki[0].Table("auth")
	if !ok || len(auth) != 1 {
		t.Fatalf("sinks.loki.auth = %v (%v)", auth, ok)
	}
	// `${…}` stays verbatim: the collector publishes the reference, not an
	// expansion of it.
	if pw, ok := auth[0].String("password"); !ok || pw != "${LOKI_PASSWORD}" {
		t.Fatalf("auth.password = %q (%v), want the reference verbatim", pw, ok)
	}

	// The multi-line literal keeps the text, and its line is the declaration's.
	transforms, ok := body.Table("transforms")
	if !ok {
		t.Fatal("transforms is missing")
	}
	redact, ok := transforms[0].Table("redact")
	if !ok || len(redact) != 1 {
		t.Fatalf("transforms.redact = %v (%v)", redact, ok)
	}
	if src, ok := redact[0].String("source"); !ok || !strings.Contains(src, "redact(.message)") {
		t.Fatalf("transforms.redact.source = %q (%v)", src, ok)
	}
	if typ, ok := redact[0].String("type"); !ok || typ != "remap" {
		t.Fatalf("transforms.redact.type = %q (%v)", typ, ok)
	}
}

// telegrafConfig is the second consumer: an array of tables per plugin, which
// is the shape that justifies `Body map[string][]Value`.
const telegrafConfig = `
[agent]
  interval = "10s"
  omit_hostname = false

[[inputs.cpu]]
  percpu = true
  totalcpu = true

[[inputs.mem]]

[[outputs.influxdb]]
  urls = ["http://127.0.0.1:8086"]
  database = "telegraf"
  skip_database_creation = false

[[outputs.prometheus_client]]
  listen = ":9273"
`

func TestParseTelegrafArraysOfTables(t *testing.T) {
	body := mustParse(t, telegrafConfig)

	cpu, ok := body.Table("inputs.cpu")
	if ok {
		t.Fatal("a dotted key in body.Table must not resolve: Table is one key, not a path")
	}
	if cpu != nil {
		t.Fatalf("cpu = %v, want nil", cpu)
	}

	inputs, ok := body.Table("inputs")
	if !ok || len(inputs) != 1 {
		t.Fatalf("inputs = %v (%v)", inputs, ok)
	}
	cpus := inputs[0]["cpu"]
	if len(cpus) != 1 || cpus[0].Kind != KindTable {
		t.Fatalf("inputs.cpu occurrences = %v, want one table", cpus)
	}
	if v, ok := cpus[0].Table.Scalar("percpu"); !ok || !v.Bool {
		t.Fatalf("inputs.cpu.percpu = %+v (%v), want true", v, ok)
	}
	mem := inputs[0]["mem"]
	if len(mem) != 1 || mem[0].Kind != KindTable {
		t.Fatalf("inputs.mem = %v, want one (empty) table", mem)
	}

	outputs, ok := body.Table("outputs")
	if !ok || len(outputs) != 1 {
		t.Fatalf("outputs = %v (%v)", outputs, ok)
	}
	influx := outputs[0]["influxdb"]
	if len(influx) != 1 {
		t.Fatalf("outputs.influxdb = %v, want one table", influx)
	}
	urls, ok := influx[0].Table.Strings("urls")
	if !ok || len(urls) != 1 || urls[0] != "http://127.0.0.1:8086" {
		t.Fatalf("urls = %v (%v)", urls, ok)
	}
	prom := outputs[0]["prometheus_client"]
	if len(prom) != 1 {
		t.Fatalf("outputs.prometheus_client = %v, want one table", prom)
	}
	if listen, ok := prom[0].Table.String("listen"); !ok || listen != ":9273" {
		t.Fatalf("listen = %q (%v)", listen, ok)
	}

	agent, ok := body.Table("agent")
	if !ok || len(agent) != 1 {
		t.Fatalf("agent = %v (%v)", agent, ok)
	}
	if hostname, ok := agent[0].Bool("omit_hostname"); !ok || hostname {
		t.Fatalf("omit_hostname = %v (%v), want false", hostname, ok)
	}
}

func TestParseScalarKinds(t *testing.T) {
	body := mustParse(t, `
str = "a\tb"
lit = 'C:\path\no-escape'
int = 24224
negative = -7
plus = +12
hex = 0x1F
oct = 0o17
bin = 0b1011
underscored = 1_000_000
float = 1.5
exponent = 6.02e23
inf = inf
nan = nan
yes = true
no = false
empty = ""
`)

	cases := []struct {
		key  string
		kind Kind
		str  string
		ival int64
		fval float64
		bval bool
	}{
		{"str", KindString, "a\tb", 0, 0, false},
		{"lit", KindString, `C:\path\no-escape`, 0, 0, false},
		{"int", KindInteger, "", 24224, 0, false},
		{"negative", KindInteger, "", -7, 0, false},
		{"plus", KindInteger, "", 12, 0, false},
		{"hex", KindInteger, "", 31, 0, false},
		{"oct", KindInteger, "", 15, 0, false},
		{"bin", KindInteger, "", 11, 0, false},
		{"underscored", KindInteger, "", 1000000, 0, false},
		{"float", KindFloat, "", 0, 1.5, false},
		{"exponent", KindFloat, "", 0, 6.02e23, false},
		{"yes", KindBool, "", 0, 0, true},
		{"no", KindBool, "", 0, 0, false},
		{"empty", KindString, "", 0, 0, false},
	}
	for _, c := range cases {
		v, ok := body.Scalar(c.key)
		if !ok {
			t.Fatalf("%s: not a scalar", c.key)
		}
		if v.Kind != c.kind {
			t.Fatalf("%s: kind = %v, want %v", c.key, v.Kind, c.kind)
		}
		if v.Line <= 0 {
			t.Fatalf("%s: line = %d, want a positive line", c.key, v.Line)
		}
		switch c.kind {
		case KindString:
			if v.Str != c.str {
				t.Fatalf("%s = %q, want %q", c.key, v.Str, c.str)
			}
		case KindInteger:
			if v.Int != c.ival {
				t.Fatalf("%s = %d, want %d", c.key, v.Int, c.ival)
			}
		case KindFloat:
			if v.Float != c.fval {
				t.Fatalf("%s = %v, want %v", c.key, v.Float, c.fval)
			}
		case KindBool:
			if v.Bool != c.bval {
				t.Fatalf("%s = %v, want %v", c.key, v.Bool, c.bval)
			}
		}
	}

	// inf and nan parse as floats; comparing them needs IsInf/IsNaN, not ==.
	if v, ok := body.Scalar("inf"); !ok || v.Kind != KindFloat {
		t.Fatalf("inf = %+v (%v), want a float", v, ok)
	}
	if v, ok := body.Scalar("nan"); !ok || v.Kind != KindFloat {
		t.Fatalf("nan = %+v (%v), want a float", v, ok)
	}
}

func TestAccessorsRefuseToCoerce(t *testing.T) {
	body := mustParse(t, `
port = 24224
quoted = "24224"
list = ["a", "b"]
mixed = ["a", 1]
table = { a = 1 }
`)

	// The whole point of the typed Value: a number is not the string a config
	// would have written, and a collector must not read one as the other.
	if _, ok := body.String("port"); ok {
		t.Fatal("String(port) must refuse an integer")
	}
	if _, ok := body.Int("quoted"); ok {
		t.Fatal("Int(quoted) must refuse a string")
	}
	if got, ok := body.Strings("list"); !ok || len(got) != 2 {
		t.Fatalf("Strings(list) = %v (%v)", got, ok)
	}
	if _, ok := body.Strings("mixed"); ok {
		t.Fatal("Strings(mixed) must refuse an array that is not all strings")
	}
	if _, ok := body.String("table"); ok {
		t.Fatal("String(table) must refuse a table")
	}
	if _, ok := body.Scalar("absent"); ok {
		t.Fatal("Scalar(absent) must report absent")
	}
}

func TestParseTablesAndDottedKeys(t *testing.T) {
	body := mustParse(t, `
[server]
host = "0.0.0.0"
port = 9000
[server.tls]
enabled = true
ca_file = "/etc/ssl/ca.pem"
[server.tls.client]
verify = false
"quoted.key" = "kept whole"
[dotted]
a.b.c = 1
`)

	server, ok := body.Table("server")
	if !ok || len(server) != 1 {
		t.Fatalf("server = %v (%v)", server, ok)
	}
	if host, ok := server[0].String("host"); !ok || host != "0.0.0.0" {
		t.Fatalf("host = %q (%v)", host, ok)
	}
	tls, ok := server[0].Table("tls")
	if !ok || len(tls) != 1 {
		t.Fatalf("server.tls = %v (%v)", tls, ok)
	}
	if ca, ok := tls[0].String("ca_file"); !ok || ca != "/etc/ssl/ca.pem" {
		t.Fatalf("ca_file = %q (%v)", ca, ok)
	}
	client, ok := tls[0].Table("client")
	if !ok || len(client) != 1 {
		t.Fatalf("server.tls.client = %v (%v)", client, ok)
	}
	if verify, ok := client[0].Bool("verify"); !ok || verify {
		t.Fatalf("verify = %v (%v), want false", verify, ok)
	}
	// A quoted key keeps its dot: a consumer must not have to guess whether
	// `quoted.key` was one name or a path.
	if v, ok := client[0].String("quoted.key"); !ok || v != "kept whole" {
		t.Fatalf("quoted.key = %q (%v)", v, ok)
	}
	if _, ok := client[0].Table("quoted"); ok {
		t.Fatal("a quoted key must not have been split into a table")
	}

	dotted, ok := body.Table("dotted")
	if !ok || len(dotted) != 1 {
		t.Fatalf("dotted = %v (%v)", dotted, ok)
	}
	a, ok := dotted[0].Table("a")
	if !ok || len(a) != 1 {
		t.Fatalf("dotted.a = %v (%v)", a, ok)
	}
	b, ok := a[0].Table("b")
	if !ok || len(b) != 1 {
		t.Fatalf("dotted.a.b = %v (%v)", b, ok)
	}
	if c, ok := b[0].Int("c"); !ok || c != 1 {
		t.Fatalf("dotted.a.b.c = %d (%v)", c, ok)
	}
}

func TestParseSubtableOfArrayElement(t *testing.T) {
	body := mustParse(t, `
[[inputs.ping]]
  urls = ["127.0.0.1"]

  [inputs.ping.tags]
    host = "localhost"

[[inputs.ping]]
  urls = ["127.0.0.2"]

  [inputs.ping.tags]
    host = "second"
`)
	inputs, ok := body.Table("inputs")
	if !ok || len(inputs) != 1 {
		t.Fatalf("inputs = %v (%v)", inputs, ok)
	}
	ping := inputs[0]["ping"]
	if len(ping) != 2 {
		t.Fatalf("inputs.ping = %d elements, want 2", len(ping))
	}
	for i, want := range []string{"localhost", "second"} {
		tags, ok := ping[i].Table.Table("tags")
		if !ok || len(tags) != 1 {
			t.Fatalf("element %d tags = %v (%v)", i, tags, ok)
		}
		if got, ok := tags[0].String("host"); !ok || got != want {
			t.Fatalf("element %d tags.host = %q (%v), want %q", i, got, ok, want)
		}
	}
}

func TestParseInlineTableAndMultiline(t *testing.T) {
	body := mustParse(t, `
options = { "systemd" = true, limit = 10 }
query = """
SELECT *
  FROM logs
"""
folded = """one \
   line"""
literal = '''
  keep\this
'''
`)
	options, ok := body.Table("options")
	if !ok || len(options) != 1 {
		t.Fatalf("options = %v (%v)", options, ok)
	}
	if v, ok := options[0].Bool("systemd"); !ok || !v {
		t.Fatalf("options.systemd = %v (%v)", v, ok)
	}
	if v, ok := options[0].Int("limit"); !ok || v != 10 {
		t.Fatalf("options.limit = %d (%v)", v, ok)
	}
	if q, ok := body.String("query"); !ok || !strings.HasPrefix(q, "SELECT *\n  FROM logs\n") {
		t.Fatalf("query = %q", q)
	}
	// A line-ending backslash joins the lines without inserting the newline.
	if f, ok := body.String("folded"); !ok || f != "one line" {
		t.Fatalf("folded = %q, want \"one line\"", f)
	}
	if l, ok := body.String("literal"); !ok || l != "  keep\\this\n" {
		t.Fatalf("literal = %q, want the backslash and the newline kept", l)
	}
}

func TestParseToleratesBOMAndCRLF(t *testing.T) {
	body := mustParse(t, "\ufeff# comment\r\n[table]\r\nkey = \"v\"\r\n\r\n# trailing\r\n")
	table, ok := body.Table("table")
	if !ok || len(table) != 1 {
		t.Fatalf("table = %v (%v)", table, ok)
	}
	if v, ok := table[0].String("key"); !ok || v != "v" {
		t.Fatalf("key = %q (%v)", v, ok)
	}
}

func TestParseRefusals(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want string
	}{
		{"duplicate key", "a = 1\na = 2\n", "defined more than once"},
		{"duplicate table", "[a]\nx = 1\n[a]\ny = 2\n", "defined more than once"},
		{"table then value", "[a]\nx = 1\n[a.b]\ny = 2\n[a]\nz = 3\n", "defined more than once"},
		{"dotted then header", "a.b = 1\n[a]\nc = 2\n", "defined by dotted keys"},
		{"value then table", "a = 1\n[a]\nb = 2\n", "names a value, not a table"},
		{"date", "when = 1979-05-27T07:32:00Z\n", "date and time literal"},
		{"time only", "when = 07:32:00\n", "date and time literal"},
		{"unknown escape", `s = "\q"`, "unknown escape"},
		{"unterminated string", `s = "abc`, "unterminated string"},
		{"newline in string", "s = \"abc\ndef\"\n", "cannot span lines"},
		{"inline table over lines", "t = {\n  a = 1\n}\n", "one line"},
		{"array without comma", "a = [1 2]\n", "separated by commas"},
		{"trailing garbage", "a = 1 b = 2\n", "one declaration per line"},
		{"empty header", "[]\n", "empty table header"},
		{"key without value", "a =\n", "expected a value"},
		{"key without equals", "a b\n", "expected ="},
		{"array not closed", "a = [1,\n", "unexpected end of file"},
		{"table not closed", "[a\n", "not closed"},
		{"bare word", "a = yes\n", "is not a TOML value"},
		{"append to plain table", "[a]\nx = 1\n[[a]]\ny = 2\n", "cannot append"},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			if _, err := Parse([]byte(c.src)); err == nil {
				t.Fatalf("Parse accepted a file it must refuse:\n%s", c.src)
			} else if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error = %q, want it to contain %q", err, c.want)
			}
		})
	}
}

// TestRefusalNamesTheLine is the property that makes a refusal actionable: a
// collector publishes "unparsable at line N", and an operator opens that line.
func TestRefusalNamesTheLine(t *testing.T) {
	src := "# comment\n\n[a]\nok = 1\nwhen = 1979-05-27\n"
	_, err := Parse([]byte(src))
	if err == nil {
		t.Fatal("Parse accepted a date literal")
	}
	if !strings.HasPrefix(err.Error(), "line 5:") {
		t.Fatalf("error = %q, want it to start with line 5:", err)
	}
}

func TestParseRefusesDeepNesting(t *testing.T) {
	var b strings.Builder
	b.WriteString("a = ")
	for i := 0; i < maxDepth+2; i++ {
		b.WriteString("[")
	}
	b.WriteString("1")
	for i := 0; i < maxDepth+2; i++ {
		b.WriteString("]")
	}
	b.WriteString("\n")
	if _, err := Parse([]byte(b.String())); err == nil {
		t.Fatal("Parse accepted nesting deeper than the cap")
	} else if !strings.Contains(err.Error(), "nesting deeper") {
		t.Fatalf("error = %q, want the depth cap named", err)
	}
}

func TestParseEmptyDocument(t *testing.T) {
	for _, src := range []string{"", "\n", "# only a comment\n", "\ufeff\n"} {
		body, err := Parse([]byte(src))
		if err != nil {
			t.Fatalf("Parse(%q): %v", src, err)
		}
		if len(body) != 0 {
			t.Fatalf("Parse(%q) = %v, want an empty body", src, body)
		}
	}
}

// TestCommentInsideString pins the one place a reader that strips comments by
// line would go wrong: the `#` is part of the value.
func TestCommentInsideString(t *testing.T) {
	body := mustParse(t, `
pattern = "# not a comment"
real = 1  # a comment
`)
	if v, ok := body.String("pattern"); !ok || v != "# not a comment" {
		t.Fatalf("pattern = %q (%v)", v, ok)
	}
	if v, ok := body.Int("real"); !ok || v != 1 {
		t.Fatalf("real = %d (%v)", v, ok)
	}
}

// TestParseNeverPanics feeds the reader the shapes a truncated or crafted file
// takes. The subject is attacker-controlled input: a panic here would take the
// whole audit down, and "it returned an error" is the only acceptable answer.
func TestParseNeverPanics(t *testing.T) {
	corpus := []string{
		"=", "==", "[", "[[", "]]", "[]", "{}", "{,}", "[,]", "a", "a=", "a==1",
		"a = [", "a = [1", "a = {", "a = {b", "a = {b=", `a = "`, `a = """`, "a = '''",
		`a = "\u`, `a = "\u00`, `a = "\U0001`, "a = \\", "a = \x00", "[a.]", "[.a]",
		"[[a].b]", "a.b.", "a. = 1", "a = 1\n[a]", "[[a]]\n[a]", "[a]\n[[a]]",
		"a = 0x", "a = 0b", "a = 0o", "a = 1__", "a = _1", "a = -", "a = +",
		"a = 1e", "a = .5", "a = 1979-13-45", "\ufeff", "#", "\r\n\r\n",
	}
	for _, src := range corpus {
		src := src
		t.Run(strconv.Quote(src), func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("panic on %q: %v", src, r)
				}
			}()
			_, _ = Parse([]byte(src))
		})
	}
}
