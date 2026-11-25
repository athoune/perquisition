// Package all_test is the skeleton's guard rail: it exercises every registered
// collector against an empty tree, so a new implementation cannot ship a nil
// result, a panic, an invalid status or a non-JSON payload without breaking the
// shared build. Run `go test ./internal/collect/all/` after touching a collector.
package all_test

import (
	"testing"

	_ "github.com/athoune/perquisition/internal/collect/all"
	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
)

// TestEveryCollectorHonoursTheContract is the conformance suite. It runs on an
// empty root on purpose: every collector must degrade explicitly instead of
// assuming a well-formed host.
func TestEveryCollectorHonoursTheContract(t *testing.T) {
	collectors := engine.Registered()
	if len(collectors) < 13 {
		t.Fatalf("only %d collectors registered; the skeleton ships 13", len(collectors))
	}

	for _, c := range collectors {
		c := c
		meta := c.Meta()
		t.Run(meta.Name, func(t *testing.T) {
			res := enginetest.Run(t, c, "", enginetest.Options{})

			// A stub must say so, and an implemented collector must not.
			isStub := res.Status == engine.StatusSkipped &&
				res.Error != nil && res.Error.Code == engine.CodeNotImplemented
			if isStub != meta.Stub {
				t.Fatalf("Meta.Stub=%v but the collector %s",
					meta.Stub, map[bool]string{true: "is implemented", false: "is still a stub"}[isStub])
			}
			if meta.Summary == "" {
				t.Fatal("Meta.Summary is required for --list-collectors")
			}
			if meta.Prerequisite && meta.RuntimeOnly {
				t.Fatal("a prerequisite fact provider cannot be runtime-only")
			}
		})
	}
}

func TestInitRunsBeforeEverythingElse(t *testing.T) {
	collectors := engine.Registered()
	first := collectors[0].Meta()
	if first.Name != "init" || !first.Prerequisite {
		t.Fatalf("first collector is %q (prerequisite=%v); init must publish facts first",
			first.Name, first.Prerequisite)
	}
}

func TestLoadIsTheOnlyExclusiveCollector(t *testing.T) {
	for _, c := range engine.Registered() {
		meta := c.Meta()
		if meta.Exclusive && meta.Name != "load" {
			t.Fatalf("%s is Exclusive; only sampled collectors should be", meta.Name)
		}
		if meta.Name == "load" && !meta.Exclusive {
			t.Fatal("load must stay Exclusive or its sample measures the audit")
		}
	}
}
