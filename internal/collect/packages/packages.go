// Package packages is a registered collector stub.
//
// Implementation: SPECS.md §6.10. This package is the unit of work: one
// agent, one branch, one collector. See AGENTS.md for the contract and for the
// files this package must not touch.
package packages

import "github.com/athoune/perquisition/internal/engine"

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name:        "packages",
		Summary:     "Installed package inventory (dpkg, apk, pacman, rpm, gentoo)",
		RuntimeOnly: false,
		Privileged:  false,
		Priority:    90,
		// Stub marks a registered collector that this build does not implement
		// yet. Delete this field when Collect does something.
		Stub: true,
	}
}

func (c *collector) Collect(*engine.Context) *engine.Result {
	return engine.NotImplemented("packages")
}
