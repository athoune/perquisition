package observability

import (
	"fmt"
	"sort"
	"sync"
)

// Parser is one engine's grammar behind the shared model. An engine package
// registers exactly one parser from its own init(), so adding an engine costs
// one package and no edit to the collector (the `internal/vhosts` pattern,
// §6.30).
type Parser interface {
	// Engine is the id published in agents[].engine, from the closed list.
	Engine() string
	// Discover finds this engine's configuration roots in the audited tree and
	// records every path it consulted, including the absent ones.
	Discover(*Env) []*Instance
	// Parse fills the instance. It records every file it reads through the
	// scope, and returns ErrNotAttempted when this build carries the package but
	// not the grammar.
	Parse(*Scope, *Instance) error
}

var (
	registryMu sync.RWMutex
	registry   = make(map[string]Parser)
)

// Register adds a parser. Registering twice is a programming error: it means
// two packages claimed one engine, and keeping one silently would make the
// audit depend on import order (same rule as engine.Register).
func Register(p Parser) {
	if p == nil {
		panic("observability: Register(nil)")
	}
	engine := p.Engine()
	if engine == "" {
		panic("observability: parser with an empty engine")
	}
	registryMu.Lock()
	defer registryMu.Unlock()
	if _, dup := registry[engine]; dup {
		panic(fmt.Sprintf("observability: engine %q registered twice", engine))
	}
	registry[engine] = p
}

// Parsers returns every registered parser, sorted by engine so the audit is
// deterministic whatever the import order was.
func Parsers() []Parser {
	registryMu.RLock()
	defer registryMu.RUnlock()
	out := make([]Parser, 0, len(registry))
	for _, p := range registry {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Engine() < out[j].Engine() })
	return out
}
