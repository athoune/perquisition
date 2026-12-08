// Which daemon one configuration file configures.
//
// `vault server` and `vault agent` share the binary, the HCL grammar and the
// -config flag, and share almost no stanza. The sets below are the markers, and
// the keys both daemons accept (`listener`, `pid_file`, `log_*`, `telemetry`)
// are deliberately absent from both: a shared key cannot decide, and a file that
// carries only shared keys is a file whose owner this build cannot name.
package vault

import "github.com/athoune/perquisition/internal/hclconf"

// The published vocabulary.
const (
	kindServer  = "server"
	kindAgent   = "agent"
	kindMixed   = "mixed"
	kindUnknown = "unknown"
)

// serverStanzas are the stanzas and settings only `vault server` reads.
var serverStanzas = map[string]bool{
	"storage": true, "ha_storage": true, "seal": true, "service_registration": true,
	"ui": true, "ui_settings": true, "cluster_name": true,
	"api_addr": true, "cluster_addr": true,
	"disable_mlock": true, "disable_clustering": true,
	"default_lease_ttl": true, "max_lease_ttl": true, "default_max_request_duration": true,
	"plugin_directory": true, "plugin_file_uid": true, "plugin_file_permissions": true,
	"plugin_tmpdir": true, "raw_storage_endpoint": true, "introspection_endpoint": true,
	"allow_audit_log_prefixing": true, "license_path": true, "cache_size": true,
	"disable_cache": true, "detect_deadlocks": true, "experiments": true,
	"enable_post_unseal_trace": true, "post_unseal_trace_directory": true,
	"disable_goroutine_trace_dump": true, "enable_unauthenticated_access": true,
	"deny_slash_in_templated_paths": true, "imprecise_lease_role_tracking": true,
	"enable_response_header_hostname": true, "enable_response_header_raft_node_id": true,
	"log_requests_level": true,
	// Enterprise-only stanzas: unmodelled, but they still say "server".
	"disable_sealwrap": true, "disable_performance_standby": true,
	"administrative_namespace_path": true, "remove_irrevocable_lease_after": true,
	"reporting": true, "sentinel": true, "replication": true, "kms_library": true,
	"adaptive_overload_protection": true,
}

// agentStanzas are the stanzas and settings only `vault agent` reads.
var agentStanzas = map[string]bool{
	"auto_auth": true, "api_proxy": true, "cache": true, "template": true,
	"template_config": true, "exec": true, "env_template": true,
	"pki_external_ca": true, "tpm_cert": true, "exit_after_auth": true,
	"disable_keep_alives": true, "disable_idle_connections": true,
	// The top-level `vault {}` block is the agent's: the server has no such
	// stanza, its own server settings are scalars.
	"vault": true,
}

// classify names the daemon a parsed file configures.
func classify(b hclconf.Body) string {
	server, agent := false, false
	for key := range b {
		if serverStanzas[key] {
			server = true
		}
		if agentStanzas[key] {
			agent = true
		}
	}
	switch {
	case server && agent:
		return kindMixed
	case server:
		return kindServer
	case agent:
		return kindAgent
	}
	return kindUnknown
}
