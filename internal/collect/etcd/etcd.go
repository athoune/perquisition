// Package etcd reports the etcd member this host declares (SPECS.md §6.26):
// which configuration file is in force, which cluster and member names it
// claims, which endpoints and TLS material it would use, and whether a member's
// data directory says this host holds state.
//
// The Kubernetes control plane is not this collector's: a kubeadm etcd is a
// static pod whose declaration lives in /etc/kubernetes/manifests/etcd.yaml, an
// artefact of the `cluster` candidate (§12). It is detected and published
// `not_parsed` so a control-plane host never reads as "no etcd".
//
// Registered as a stub: the platform lands the ladder, the budget and the
// envelope key, and the implementation follows in its own branch (AGENTS.md).
package etcd

import "github.com/athoune/perquisition/internal/engine"

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name: "etcd",
		Summary: "etcd member declaration: cluster, endpoints and TLS paths, " +
			"data-directory state; the Kubernetes static pod is detected, not parsed",
		// Every read goes through ctx.Root, so an image answers it completely.
		RuntimeOnly: false,
		// A 0640 root:etcd env file and a 0700 data directory are the common
		// case; the refusal is a `partial` naming the path, never a skip.
		Privileged: true,
		// Declaration only: nothing joins on it inside the probe.
		Priority: 50,

		// `make stubs` greps this literal line, and a release must print
		// nothing: the stub is deleted by the branch that implements it.
		Stub: true,
	}
}

func (c *collector) Collect(ctx *engine.Context) *engine.Result {
	return engine.NotImplemented("etcd")
}
