package network

import (
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
)

// nameGuess returns the service name for a port, or nil. It is a guess, and
// an invented name would be a fact nobody asked for (SPECS.md §1, principle
// 7): nil is the honest answer for a port neither source knows.
type nameGuess func(port int, proto string) *string

// newServiceGuesser builds the lookup §6.9 describes: /etc/services first —
// it is the audited host's own database and it knows protocols — then the
// short well-known table of keywords.yaml.
func newServiceGuesser(ctx *engine.Context) nameGuess {
	var services map[string]string
	path := ctx.Config.Network.ServicesFile
	if path == "" {
		path = "/etc/services"
	}
	// 1 MiB is far beyond any real services file; a truncated one simply
	// loses the tail of the guesses, which are guesses anyway.
	if b, _, err := ctx.Root.ReadFileLimited(path, 1<<20); err == nil {
		services = parseServices(string(b))
	}
	wellKnown := ctx.Config.Network.WellKnownPorts

	return func(port int, proto string) *string {
		if name, ok := services[serviceKey(port, proto)]; ok {
			return &name
		}
		// The YAML table has no protocol column and most of its entries are
		// TCP services: calling a bound UDP port "redis" would be a wrong
		// positive. /etc/services, which does carry /udp entries, stays the
		// only source for UDP.
		if strings.HasPrefix(proto, "tcp") {
			if name, ok := wellKnown[port]; ok {
				return &name
			}
		}
		return nil
	}
}

// parseServices reads /etc/services: `name port/proto [aliases]`, `#`
// comments allowed anywhere after the name.
func parseServices(content string) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(content, "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key, ok := normalizeServiceKey(fields[1])
		if !ok {
			continue
		}
		if _, dup := out[key]; dup {
			continue // the file order is the tie-break, so the result is stable
		}
		out[key] = fields[0]
	}
	return out
}

// normalizeServiceKey canonicalizes "22/tcp" — and the rare "22/tcp6" — so
// the file and the lookup agree on one spelling.
func normalizeServiceKey(s string) (string, bool) {
	port, proto, ok := strings.Cut(s, "/")
	if !ok || port == "" || proto == "" {
		return "", false
	}
	if _, err := strconv.Atoi(port); err != nil {
		return "", false
	}
	return port + "/" + strings.TrimSuffix(proto, "6"), true
}

// serviceKey is the lookup form of one (port, protocol) pair.
func serviceKey(port int, proto string) string {
	return strconv.Itoa(port) + "/" + strings.TrimSuffix(proto, "6")
}
