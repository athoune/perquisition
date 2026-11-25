// Package sudo is a registered collector stub.
//
// Implementation: SPECS.md §6.11. This package is the unit of work: one
// agent, one branch, one collector. See AGENTS.md for the contract and for the
// files this package must not touch.
package sudo

import "github.com/athoune/perquisition/internal/engine"

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name:        "sudo",
		Summary:     "Passwordless sudo rights parsed from sudoers",
		RuntimeOnly: false,
		Privileged:  true,
		Priority:    50,
		// Stub marks a registered collector that this build does not implement
		// yet. Delete this field when Collect does something.
		Stub: true,
	}
}

func (c *collector) Collect(*engine.Context) *engine.Result {
	return engine.NotImplemented("sudo")
}
