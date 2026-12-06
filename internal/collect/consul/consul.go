// Package consul reports the Consul agent this host declares (SPECS.md §6.27):
// datacenter, node, role, join targets, addresses, ports, TLS material, ACL
// *names*, and the services and checks the agent would register from this
// host's configuration.
//
// The merge order is the grammar: the agent loads files in lexical order within
// a directory, and later files override earlier ones for scalar keys, while the
// command line outranks every file. A sorted `config_paths` would therefore be
// the same names with the winner's identity removed.
//
// Registered as a stub: the platform lands the ladder, the budget and the
// envelope key, and the implementation follows in its own branch (AGENTS.md).
package consul

import "github.com/athoune/perquisition/internal/engine"

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name: "consul",
		Summary: "Consul agent declaration: datacenter, role, join targets, TLS paths, " +
			"ACL token names and the service/check catalogue the files register",
		// File reads only: an image answers it completely.
		RuntimeOnly: false,
		// /etc/consul.d is 0750 consul:consul on some distributions; the
		// refusal is a `partial` naming the directory.
		Privileged: true,
		Priority:   50,

		// `make stubs` greps this literal line, and a release must print
		// nothing: the stub is deleted by the branch that implements it.
		Stub: true,
	}
}

func (c *collector) Collect(ctx *engine.Context) *engine.Result {
	return engine.NotImplemented("consul")
}
