// Package vault reports what this host declares about HashiCorp Vault
// (SPECS.md §6.29): the server's configuration — backend and local path,
// listeners and TLS material, seal type and where its credentials come from —
// and each agent's — which server it talks to and whether it verifies it, which
// auth method, and where the tokens it obtains are written.
//
// One collector, two daemons: `vault server` and `vault agent` share the binary,
// the HCL grammar and the -config flag, and share almost no stanza. The file's
// stanza set says which daemon it configures; a file carrying both is a finding,
// never a guess.
package vault

import "github.com/athoune/perquisition/internal/engine"

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name: "vault",
		Summary: "Vault server and agent declarations: backend and local state, listeners and " +
			"TLS paths, seal type and credential references, and where an agent writes its tokens",
		// File reads only: an image answers it completely.
		RuntimeOnly: false,
		// /etc/vault.d is 0750 root:vault and vault.hcl 0640 on the packaging.
		Privileged: true,
		Priority:   50,
		Stub:       true,
	}
}

func (c *collector) Collect(*engine.Context) *engine.Result {
	return engine.NotImplemented("vault")
}
