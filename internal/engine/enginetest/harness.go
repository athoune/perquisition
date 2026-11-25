// Package enginetest builds the same Context the runner hands to a collector,
// so a collector can be tested from a fixture tree without a container, without
// root and without the rest of the audit (SPECS.md §11).
//
// It is test-only: nothing in cmd/ imports it.
package enginetest

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/athoune/perquisition/internal/config"
	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/execx"
	"github.com/athoune/perquisition/internal/facts"
	"github.com/athoune/perquisition/internal/fsx"
)

// Options tune the fake context. Zero values are the safe ones: live mode,
// sampling disabled (tests must not sleep).
type Options struct {
	Offline  bool
	Sample   time.Duration
	Timeout  time.Duration
	RawPkgDB bool
}

// Tree materialises a fixture filesystem in a temporary directory and returns
// its path. Keys are absolute collector paths ("/etc/os-release").
//
// Fixture trees are built in code rather than committed under testdata/ for the
// cases that need symlinks or unusual permissions, which git cannot carry
// portably. Committed roots stay the right choice for large golden fixtures.
func Tree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("enginetest: mkdir %s: %v", filepath.Dir(path), err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatalf("enginetest: write %s: %v", name, err)
		}
	}
	return dir
}

// Symlink creates a symlink inside a fixture tree.
func Symlink(t *testing.T, dir, target, link string) {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(link))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("enginetest: mkdir %s: %v", filepath.Dir(path), err)
	}
	_ = os.Remove(path)
	if err := os.Symlink(target, path); err != nil {
		t.Fatalf("enginetest: symlink %s -> %s: %v", link, target, err)
	}
}

// Context opens dir as the audited root and returns a Context wired like the
// runner's. Everything is released through t.Cleanup.
func Context(t *testing.T, dir string, opts Options) *engine.Context {
	t.Helper()
	if dir == "" {
		dir = t.TempDir()
	}
	root, err := fsx.Open(dir)
	if err != nil {
		t.Fatalf("enginetest: open root %s: %v", dir, err)
	}
	t.Cleanup(func() { _ = root.Close() })

	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("enginetest: load keywords.yaml: %v", err)
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	t.Cleanup(cancel)

	return &engine.Context{
		Context:  ctx,
		Root:     root,
		Offline:  opts.Offline,
		Exec:     &execx.Runner{Offline: opts.Offline, Path: cfg.Exec.Path, Timeout: 5 * time.Second},
		Config:   cfg,
		Sample:   opts.Sample,
		Log:      slog.New(slog.NewTextHandler(testWriter{t}, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Facts:    facts.NewSet(),
		RawPkgDB: opts.RawPkgDB,
	}
}

// Run executes a collector against a fixture tree and enforces the result
// contract. Every collector test should go through it: a test that only checks
// the happy path lets a panic or an invalid status ship.
func Run(t *testing.T, c engine.Collector, dir string, opts Options) *engine.Result {
	t.Helper()
	ctx := Context(t, dir, opts)
	res := c.Collect(ctx)
	if res == nil {
		t.Fatalf("%s: Collect returned nil", c.Meta().Name)
	}
	if err := res.Validate(); err != nil {
		t.Fatalf("%s: invalid result: %v", c.Meta().Name, err)
	}
	if _, err := json.Marshal(res); err != nil {
		t.Fatalf("%s: result is not JSON-marshalable: %v", c.Meta().Name, err)
	}
	return res
}

// Lookup returns a registered collector. Tests import the collector package
// blank so this both fetches it and proves it registers itself.
func Lookup(t *testing.T, name string) engine.Collector {
	t.Helper()
	c, ok := engine.Lookup(name)
	if !ok {
		t.Fatalf("collector %q is not registered", name)
	}
	return c
}

// JSON renders a value with the envelope's encoder settings, for golden
// comparisons inside a collector's own tests.
func JSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatalf("enginetest: marshal: %v", err)
	}
	return string(b)
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Log(string(p))
	return len(p), nil
}

// Discard is a logger for tests that do not want their output.
func Discard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }
