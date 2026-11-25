// Package facts carries knowledge one collector establishes and others consume.
//
// Today there is one fact set: init detection (SPECS.md §5). It lives in its own
// package rather than in engine so that collectors can depend on the shape
// without depending on the engine's scheduling.
//
// The engine runs prerequisite collectors in an earlier wave, so a read-only
// accessor is enough; the mutex exists for the race detector and for the day a
// fact is produced inside a parallel wave.
package facts

import "sync"

// Init is what the init collector found. Zero values mean "unknown", never
// "false" or "none" — a skipped detection must not look like a positive answer.
type Init struct {
	// PID1 is the comm of process 1, empty when /proc is unavailable.
	PID1 string
	// PID1Exe is the resolved /proc/1/exe, empty when unreadable.
	PID1Exe string
	// InitSystem is one of systemd, openrc, sysvinit, busybox, unknown.
	InitSystem string
	// IsContainer is the container verdict from the init collector.
	IsContainer bool
	// Signals lists the evidence behind the verdict, so a wrong answer is
	// explainable rather than mysterious.
	Signals []string
}

// Set is the shared fact bag handed to every collector.
type Set struct {
	mu   sync.RWMutex
	init *Init
}

// NewSet returns an empty fact bag.
func NewSet() *Set { return &Set{} }

// SetInit publishes the init detection result.
func (s *Set) SetInit(i Init) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := i
	cp.Signals = append([]string(nil), i.Signals...)
	s.init = &cp
}

// Init returns the init detection result and whether it was published.
func (s *Set) Init() (Init, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.init == nil {
		return Init{}, false
	}
	cp := *s.init
	cp.Signals = append([]string(nil), s.init.Signals...)
	return cp, true
}

// InitSystem returns the detected init system, or "" when unknown.
func (s *Set) InitSystem() string {
	if i, ok := s.Init(); ok {
		return i.InitSystem
	}
	return ""
}

// Container reports the container verdict and whether it was established.
func (s *Set) Container() (bool, bool) {
	if i, ok := s.Init(); ok {
		return i.IsContainer, true
	}
	return false, false
}
