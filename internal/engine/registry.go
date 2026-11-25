package engine

import (
	"fmt"
	"sort"
	"sync"
)

var (
	registryMu sync.RWMutex
	registry   = make(map[string]Collector)
)

// Register adds a collector to the global registry. Collector packages call it
// from init(); internal/collect/all blank-imports them in one place.
//
// Registering twice is a programming error, not a runtime condition: it means
// two packages claimed the same --only name, and silently keeping one would
// make the audit depend on import order.
func Register(c Collector) {
	if c == nil {
		panic("engine: Register(nil)")
	}
	meta := c.Meta()
	if meta.Name == "" {
		panic("engine: collector with an empty name")
	}
	registryMu.Lock()
	defer registryMu.Unlock()
	if _, dup := registry[meta.Name]; dup {
		panic(fmt.Sprintf("engine: collector %q registered twice", meta.Name))
	}
	registry[meta.Name] = c
}

// Lookup returns a registered collector by name.
func Lookup(name string) (Collector, bool) {
	registryMu.RLock()
	defer registryMu.RUnlock()
	c, ok := registry[name]
	return c, ok
}

// Registered returns every collector, sorted by (priority, name) so that
// scheduling and --list-collectors are deterministic.
func Registered() []Collector {
	registryMu.RLock()
	defer registryMu.RUnlock()
	out := make([]Collector, 0, len(registry))
	for _, c := range registry {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		mi, mj := out[i].Meta(), out[j].Meta()
		if mi.Priority != mj.Priority {
			return mi.Priority < mj.Priority
		}
		return mi.Name < mj.Name
	})
	return out
}

// Names returns the registered collector names, sorted.
func Names() []string {
	colls := Registered()
	out := make([]string, len(colls))
	for i, c := range colls {
		out[i] = c.Meta().Name
	}
	return out
}
