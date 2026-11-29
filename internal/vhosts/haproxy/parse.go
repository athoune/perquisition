package haproxy

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/vhosts"
)

// line is one logical configuration line: comments stripped, `\` continuations
// joined, surrounding whitespace removed. text is what rules[].verbatim
// carries, so it stays the line a human will find in the file.
type line struct {
	text    string
	keyword string
	args    []string
	number  int
}

// section is one top-level block of a configuration file. kind is the
// engine's own word (global, defaults, frontend, backend, listen, …); only
// frontend and listen are entry points.
type section struct {
	kind  string
	name  string
	file  int
	line  int
	lines []line
}

// sectionKinds is the closed set of haproxy section headers. A line whose
// keyword is in this set opens a section; everything else belongs to the
// section above it. This is how the engine itself decides, so an indentation
// nobody standardised cannot change the reading.
var sectionKinds = map[string]bool{
	"global": true, "defaults": true, "frontend": true, "backend": true,
	"listen": true, "resolvers": true, "peers": true, "cache": true,
	"ring": true, "log-forward": true, "mailers": true, "program": true,
	"http-errors": true, "fcgi-app": true, "userlist": true, "traces": true,
	"acme": true, "crt-store": true,
}

// splitSections cuts one file into sections and reports how many lines could
// not be attributed. A directive before any section is a malformed file:
// haproxy refuses it at startup, and the fact to publish is our inability to
// read it, not a property of the host.
func splitSections(f file, index int) ([]section, int) {
	lines, problems := scan(string(f.content))
	var out []section
	cur := -1
	for _, l := range lines {
		if sectionKinds[l.keyword] {
			out = append(out, section{
				kind: l.keyword,
				name: firstArg(l.args),
				file: index,
				line: l.number,
			})
			cur = len(out) - 1
			continue
		}
		if cur < 0 {
			problems++
			continue
		}
		out[cur].lines = append(out[cur].lines, l)
	}
	return out, problems
}

// scan turns a file into logical lines. It never fails: a malformed fragment is
// counted and skipped, so one bad line cannot hide the rest of the file.
func scan(content string) ([]line, int) {
	raw := strings.Split(content, "\n")
	var (
		out      []line
		problems int
	)
	for i := 0; i < len(raw); i++ {
		start := i + 1
		text := stripComment(raw[i])
		for {
			trimmed := strings.TrimRight(text, " \t\r")
			if !strings.HasSuffix(trimmed, "\\") {
				text = trimmed
				break
			}
			if i+1 >= len(raw) {
				// A continuation that ends at EOF is a fragment, not a line.
				problems++
				text = strings.TrimSuffix(trimmed, "\\")
				break
			}
			text = strings.TrimSuffix(trimmed, "\\") + " " + stripComment(raw[i+1])
			i++
		}
		text = strings.TrimSpace(text)
		if text == "" {
			continue
		}
		keyword, args := splitArgs(text)
		if keyword == "" {
			problems++
			continue
		}
		out = append(out, line{text: text, keyword: keyword, args: args, number: start})
	}
	return out, problems
}

// stripComment removes a haproxy comment. `#` starts one at the beginning of a
// line or after whitespace, and never inside a double-quoted argument — a URL
// fragment in a redirect therefore survives.
func stripComment(s string) string {
	inQuote := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if inQuote {
				i++ // the escaped byte is not a delimiter
			}
		case '"':
			inQuote = !inQuote
		case '#':
			if inQuote {
				continue
			}
			if i == 0 || s[i-1] == ' ' || s[i-1] == '\t' {
				return s[:i]
			}
		}
	}
	return s
}

// splitArgs returns the keyword and its arguments. Double quotes group one
// argument; the quotes themselves stay in line.text, so verbatim is verbatim.
func splitArgs(s string) (string, []string) {
	var (
		fields []string
		cur    strings.Builder
		quote  bool
		esc    bool
		have   bool
	)
	flush := func() {
		if have {
			fields = append(fields, cur.String())
			cur.Reset()
			have = false
		}
	}
	for _, c := range s {
		switch {
		case esc:
			cur.WriteRune(c)
			esc = false
			have = true
		case c == '\\' && quote:
			cur.WriteRune(c)
			esc = true
			have = true
		case c == '"':
			quote = !quote
			have = true
		case (c == ' ' || c == '\t') && !quote:
			flush()
		default:
			cur.WriteRune(c)
			have = true
		}
	}
	flush()
	if len(fields) == 0 {
		return "", nil
	}
	return fields[0], fields[1:]
}

func firstArg(args []string) string {
	if len(args) == 0 {
		return ""
	}
	return args[0]
}

// linesWith returns the lines of a section that use one keyword, in file order.
func linesWith(s *section, keyword string) []line {
	if s == nil {
		return nil
	}
	var out []line
	for _, l := range s.lines {
		if l.keyword == keyword {
			out = append(out, l)
		}
	}
	return out
}

// effective returns the last value of a directive in the section, or the one
// the section inherits from its defaults block. An absent directive is not
// false, it is whatever the section inherits: `from` names the block the value
// came from, so the vhost can publish it with that provenance (§6.22).
func effective(s, dflt *section, keyword string) (string, *section) {
	for i := len(s.lines) - 1; i >= 0; i-- {
		if s.lines[i].keyword == keyword {
			return lastArg(s.lines[i]), nil
		}
	}
	if dflt != nil {
		for i := len(dflt.lines) - 1; i >= 0; i-- {
			if dflt.lines[i].keyword == keyword {
				return lastArg(dflt.lines[i]), dflt
			}
		}
	}
	return "", nil
}

func lastArg(l line) string {
	if len(l.args) == 0 {
		return ""
	}
	return l.args[len(l.args)-1]
}

// bindSpec is one address of one bind line. address is nil for a bind that is
// not an IP socket, and port is 0 there.
type bindSpec struct {
	address *string
	port    int
	proto   string
	socket  *string
}

// bindParams are the bind parameters this parser publishes. Only the ones that
// reach a published field are kept: a parameter nobody reads would be a lie
// about what this collector covers.
type bindParams struct {
	ssl    bool
	crt    string
	key    string
	minVer string
	name   *string
	proto  string
}

// parseBind reads one `bind` line. dropped counts ports a range asked for and
// our budget refused, so the caller can publish the limit instead of hiding it.
func parseBind(args []string, maxPorts int) (specs []bindSpec, params bindParams, dropped int, err error) {
	if len(args) == 0 {
		return nil, params, 0, fmt.Errorf("no address")
	}
	specs, dropped, err = parseBindAddrs(args[0], maxPorts)
	if err != nil {
		return nil, params, 0, err
	}

	for i := 1; i < len(args); i++ {
		value := func() (string, bool) {
			if i+1 >= len(args) {
				return "", false
			}
			return args[i+1], true
		}
		switch args[i] {
		case "ssl":
			params.ssl = true
			// `ssl` may be followed by parameters; nothing to consume.
		case "crt":
			if v, ok := value(); ok {
				if params.crt == "" {
					params.crt = v
				}
				i++
			}
		case "crt-list":
			if _, ok := value(); ok {
				// A file listing certificates: the paths inside it are not a
				// declaration this parser may read, and the certificate itself
				// stays null rather than guessed.
				i++
			}
		case "key":
			if v, ok := value(); ok {
				params.key = v
				i++
			}
		case "ssl-min-ver":
			if v, ok := value(); ok {
				params.minVer = v
				i++
			}
		case "name":
			if v, ok := value(); ok {
				n := v
				params.name = &n
				i++
			}
		case "proto":
			if v, ok := value(); ok {
				params.proto = strings.ToLower(v)
				i++
			}
		}
	}
	if params.proto == "udp" {
		for i := range specs {
			specs[i].proto = "udp"
		}
	}
	return specs, params, dropped, nil
}

// parseBindAddrs splits the comma-separated address list of a bind line. A port
// range is expanded (a listener on 80-90 can answer on 85), bounded by the glob
// budget so a `1-65535` typo cannot allocate a million rows.
func parseBindAddrs(list string, maxPorts int) ([]bindSpec, int, error) {
	var (
		out     []bindSpec
		dropped int
	)
	for _, raw := range strings.Split(list, ",") {
		spec := strings.TrimSpace(raw)
		if spec == "" {
			continue
		}
		proto := "tcp"
		switch {
		case strings.HasPrefix(spec, "quic4@"):
			spec, proto = strings.TrimPrefix(spec, "quic4@"), "udp"
		case strings.HasPrefix(spec, "quic6@"):
			spec, proto = strings.TrimPrefix(spec, "quic6@"), "udp"
		case strings.HasPrefix(spec, "ipv4@"), strings.HasPrefix(spec, "ipv6@"):
			spec = spec[len("ipv4@"):]
		}

		switch {
		case strings.HasPrefix(spec, "/"):
			socket := "unix:" + spec
			out = append(out, bindSpec{socket: &socket, proto: proto})
			continue
		case strings.HasPrefix(spec, "abns@"), strings.HasPrefix(spec, "abnsz@"),
			strings.HasPrefix(spec, "fd@"), strings.HasPrefix(spec, "sockpair@"):
			socket := spec
			out = append(out, bindSpec{socket: &socket, proto: proto})
			continue
		}

		addr, ports, err := splitAddrPort(spec)
		if err != nil {
			return nil, 0, err
		}
		for _, p := range ports {
			if len(out) >= maxPorts {
				dropped++
				continue
			}
			a := addr
			out = append(out, bindSpec{address: &a, port: p, proto: proto})
		}
	}
	if len(out) == 0 && dropped == 0 {
		return nil, 0, fmt.Errorf("no address")
	}
	return out, dropped, nil
}

// splitAddrPort reads `[v6]:port`, `host:port`, `*:port`, `:port` and a port
// range. A bind without a port is a configuration error haproxy would refuse,
// so it is a parse finding rather than a row with a guessed port.
func splitAddrPort(s string) (string, []int, error) {
	var host, ports string
	if strings.HasPrefix(s, "[") {
		end := strings.IndexByte(s, ']')
		if end < 0 {
			return "", nil, fmt.Errorf("unterminated IPv6 literal %q", s)
		}
		host = s[1:end]
		rest := s[end+1:]
		if !strings.HasPrefix(rest, ":") {
			return "", nil, fmt.Errorf("%q has no port", s)
		}
		ports = rest[1:]
	} else {
		i := strings.LastIndexByte(s, ':')
		if i < 0 {
			return "", nil, fmt.Errorf("%q has no port", s)
		}
		host, ports = s[:i], s[i+1:]
	}
	if host == "" || host == "*" {
		host = "*"
	}
	if ports == "" {
		return "", nil, fmt.Errorf("%q has no port", s)
	}

	first, last := ports, ports
	if i := strings.IndexByte(ports, '-'); i >= 0 {
		first, last = ports[:i], ports[i+1:]
	}
	lo, err := strconv.Atoi(first)
	if err != nil || lo < 1 || lo > 65535 {
		return "", nil, fmt.Errorf("%q is not a port", first)
	}
	hi := lo
	if last != first {
		hi, err = strconv.Atoi(last)
		if err != nil || hi < lo || hi > 65535 {
			return "", nil, fmt.Errorf("%q is not a port range", ports)
		}
	}
	out := make([]int, 0, hi-lo+1)
	for p := lo; p <= hi; p++ {
		out = append(out, p)
	}
	return host, out, nil
}

// hostMatch is what a one-to-one host matcher covers, and whether it matched on
// SNI. A name extracted from `req_ssl_sni` also proves the entry point does not
// terminate TLS.
type hostMatch struct {
	names []vhosts.Name
	sni   bool
}

// hostMatcher reads an ACL operand list — `hdr(host) -i app.example.com` — and
// reports whether it is a one-to-one hostname matcher.
//
// Anything richer is refused on purpose: a map (`-f`), a regex, a compound
// condition or a non-host criterion is not a set of names, and publishing a
// guess would give Phase 2 a matcher the engine does not have. Those stay in
// rules[] verbatim (§6.22).
func hostMatcher(args []string) (hostMatch, bool) {
	if len(args) < 2 {
		return hostMatch{}, false
	}
	criterion := strings.ToLower(args[0])
	sni := false
	switch criterion {
	case "hdr(host)":
	case "req_ssl_sni", "ssl_fc_sni", "ssl_bc_sni":
		sni = true
	default:
		return hostMatch{}, false
	}

	method := "str"
	var values []string
	for i := 1; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			values = append(values, a)
			continue
		}
		switch a {
		case "-i", "-u", "--":
			// Case folding and uniqueness do not change what the value covers.
		case "-m":
			if i+1 >= len(args) {
				return hostMatch{}, false
			}
			i++
			method = strings.ToLower(args[i])
		case "-f", "-M":
			// A pattern or map file: the names are not in this declaration.
			return hostMatch{}, false
		default:
			return hostMatch{}, false
		}
	}
	if len(values) == 0 {
		return hostMatch{}, false
	}
	switch method {
	case "str", "beg", "end", "reg":
	default:
		return hostMatch{}, false
	}

	out := hostMatch{sni: sni}
	for _, v := range values {
		kind := vhosts.ClassifyName(v)
		switch method {
		case "beg":
			kind = vhosts.NameWildcardStart
		case "end":
			kind = vhosts.NameWildcardEnd
		case "reg":
			kind = vhosts.NameRegex
		}
		out.names = append(out.names, vhosts.Name{Value: v, Kind: kind})
	}
	return out, true
}

// useBackend is one `use_backend` line, split into what it names and what it
// conditions on.
type useBackend struct {
	backend    string
	unless     bool
	conditions []string
}

func parseUseBackend(l line) (useBackend, bool) {
	if len(l.args) == 0 {
		return useBackend{}, false
	}
	ub := useBackend{backend: l.args[0]}
	rest := l.args[1:]
	if len(rest) == 0 {
		return ub, true
	}
	switch rest[0] {
	case "if":
		rest = rest[1:]
	case "unless":
		ub.unless = true
		rest = rest[1:]
	}
	ub.conditions = splitConditions(rest)
	return ub, true
}

// splitConditions groups an ACL expression list into verbatim matchers. A
// braced group is one matcher even when it contains spaces; an ACL name is one
// on its own.
func splitConditions(tokens []string) []string {
	var out []string
	for i := 0; i < len(tokens); i++ {
		t := tokens[i]
		if !strings.HasPrefix(t, "{") {
			out = append(out, t)
			continue
		}
		var b strings.Builder
		b.WriteString(t)
		for !strings.HasSuffix(t, "}") && i+1 < len(tokens) {
			i++
			t = tokens[i]
			b.WriteByte(' ')
			b.WriteString(t)
		}
		out = append(out, b.String())
	}
	return out
}
