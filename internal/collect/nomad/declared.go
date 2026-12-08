// The allowlist of SPECS.md §6.28, one field per key, and the Stat the audit
// needs: a key file's presence is a fact, its bytes are not.
package nomad

import (
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
)

// buildDeclared maps the merged scalars onto the allowlist. A value that is not
// the type its key requires is refused earlier, by the merge's validate.
func (s *scan) buildDeclared(scalars map[string]string, lists map[string][]string) (*declared, error) {
	d := &declared{
		Addresses: endpoints{},
		Advertise: endpoints{},
		Ports:     portsDecl{},
		Server: serverDecl{
			ServerJoin: serverJoinDecl{
				RetryJoin: listOr(lists, "server.server_join.retry_join"),
				StartJoin: listOr(lists, "server.server_join.start_join"),
			},
		},
		Client: clientDecl{
			Servers: listOr(lists, "client.servers"),
			ServerJoin: clientJoinDecl{
				RetryJoin: listOr(lists, "client.server_join.retry_join"),
			},
			MetaKeys:      sortedKeys(s.extracted.metaKeys),
			OptionsKeys:   sortedKeys(s.extracted.optionKeys),
			ChrootEnvKeys: sortedKeys(s.extracted.chrootKeys),
			HostNetworks:  sortedKeys(s.extracted.hostNetworks),
			HostVolumes:   nonNilVolumes(s.extracted.hostVolumes),
		},
		Vault:   nonNilVaults(s.extracted.vaults),
		Consul:  nonNilConsuls(s.extracted.consuls),
		Audit:   auditDecl{Sinks: nonNilSinks(s.extracted.sinks), Filters: nonNilFilters(s.extracted.filters)},
		Plugins: nonNilPlugins(s.extracted.plugins),
	}

	d.Region = sget(scalars, "region")
	d.Datacenter = sget(scalars, "datacenter")
	d.Name = sget(scalars, "name")
	d.DataDir = sget(scalars, "data_dir")
	d.PluginDir = sget(scalars, "plugin_dir")
	d.BindAddr = sget(scalars, "bind_addr")
	d.Addresses.HTTP = sget(scalars, "addresses.http")
	d.Addresses.RPC = sget(scalars, "addresses.rpc")
	d.Addresses.Serf = sget(scalars, "addresses.serf")
	d.Advertise.HTTP = sget(scalars, "advertise.http")
	d.Advertise.RPC = sget(scalars, "advertise.rpc")
	d.Advertise.Serf = sget(scalars, "advertise.serf")

	var err error
	if d.Ports.HTTP, err = siget(scalars, "ports.http"); err != nil {
		return nil, err
	}
	if d.Ports.RPC, err = siget(scalars, "ports.rpc"); err != nil {
		return nil, err
	}
	if d.Ports.Serf, err = siget(scalars, "ports.serf"); err != nil {
		return nil, err
	}

	d.LogLevel = sget(scalars, "log_level")
	d.LogFile = sget(scalars, "log_file")
	for _, f := range []struct {
		key string
		dst **bool
	}{
		{"log_json", &d.LogJSON},
		{"enable_debug", &d.EnableDebug},
		{"enable_syslog", &d.EnableSyslog},
		{"disable_update_check", &d.DisableUpdateCheck},
		{"leave_on_interrupt", &d.LeaveOnInterrupt},
		{"leave_on_terminate", &d.LeaveOnTerminate},
	} {
		if *f.dst, err = sbget(scalars, f.key); err != nil {
			return nil, err
		}
	}

	d.Server.Enabled = mustBool(scalars, "server.enabled")
	d.Server.AuthoritativeRegion = sget(scalars, "server.authoritative_region")
	d.Server.NonVotingServer = mustBool(scalars, "server.non_voting_server")
	d.Server.RaftLogstoreBackend = sget(scalars, "server.raft_logstore.backend")
	d.Server.DataDir = sget(scalars, "server.data_dir")
	d.Server.LicensePath = sget(scalars, "server.license_path")
	if d.Server.BootstrapExpect, err = siget(scalars, "server.bootstrap_expect"); err != nil {
		return nil, err
	}
	if d.Server.RaftProtocol, err = siget(scalars, "server.raft_protocol"); err != nil {
		return nil, err
	}
	d.Server.ServerJoin.RetryMax = mustInt(scalars, "server.server_join.retry_max")
	d.Server.ServerJoin.RetryInterval = sget(scalars, "server.server_join.retry_interval")
	d.Server.LicensePresent = s.pathPresent(d.Server.LicensePath)

	d.Client.Enabled = mustBool(scalars, "client.enabled")
	d.Client.NodeClass = sget(scalars, "client.node_class")
	d.Client.NodePool = sget(scalars, "client.node_pool")
	d.Client.DisableRemoteExec = mustBool(scalars, "client.disable_remote_exec")
	d.Client.StateDir = sget(scalars, "client.state_dir")
	d.Client.AllocDir = sget(scalars, "client.alloc_dir")
	d.Client.ServerJoin.RetryMax = mustInt(scalars, "client.server_join.retry_max")
	d.Client.ServerJoin.RetryInterval = sget(scalars, "client.server_join.retry_interval")
	d.Client.DriverAllowlist = driverList(s.extracted.driverAllow)
	d.Client.DriverDenylist = driverList(s.extracted.driverDeny)
	if d.Client.Reserved.CPU, err = siget(scalars, "client.reserved.cpu"); err != nil {
		return nil, err
	}
	if d.Client.Reserved.Memory, err = siget(scalars, "client.reserved.memory"); err != nil {
		return nil, err
	}
	if d.Client.Reserved.Disk, err = siget(scalars, "client.reserved.disk"); err != nil {
		return nil, err
	}
	d.Client.Reserved.ReservedPorts = sget(scalars, "client.reserved.reserved_ports")

	d.ACL.Enabled = mustBool(scalars, "acl.enabled")
	d.ACL.TokenTTL = sget(scalars, "acl.token_ttl")
	d.ACL.PolicyTTL = sget(scalars, "acl.policy_ttl")
	d.ACL.RoleTTL = sget(scalars, "acl.role_ttl")
	d.ACL.TokenMinExpirationTTL = sget(scalars, "acl.token_min_expiration_ttl")
	d.ACL.TokenMaxExpirationTTL = sget(scalars, "acl.token_max_expiration_ttl")

	d.TLS.HTTP = mustBool(scalars, "tls.http")
	d.TLS.RPC = mustBool(scalars, "tls.rpc")
	d.TLS.CAFile = sget(scalars, "tls.ca_file")
	d.TLS.CertFile = sget(scalars, "tls.cert_file")
	d.TLS.KeyFile = sget(scalars, "tls.key_file")
	d.TLS.VerifyServerHostname = mustBool(scalars, "tls.verify_server_hostname")
	d.TLS.VerifyHTTPSClient = mustBool(scalars, "tls.verify_https_client")
	d.TLS.TLSMinVersion = sget(scalars, "tls.tls_min_version")
	d.TLS.RPCUpgradeMode = mustBool(scalars, "tls.rpc_upgrade_mode")
	d.TLS.KeyPresent = s.keyPresent(d.TLS.KeyFile)

	d.UI.Enabled = mustBool(scalars, "ui.enabled")
	d.UI.ShowCLIHints = mustBool(scalars, "ui.show_cli_hints")
	d.UI.ConsulUIURL = sget(scalars, "ui.consul.ui_url")
	d.UI.VaultUIURL = sget(scalars, "ui.vault.ui_url")
	d.UI.LabelText = sget(scalars, "ui.label.text")

	d.Audit.Enabled = mustBool(scalars, "audit.enabled")

	for i := range d.Vault {
		d.Vault[i].KeyPresent = s.keyPresent(d.Vault[i].KeyFile)
	}
	for i := range d.Consul {
		d.Consul[i].KeyPresent = s.keyPresent(d.Consul[i].KeyFile)
	}
	return d, nil
}

// listOr returns a list key, always as an array.
func listOr(lists map[string][]string, key string) []string {
	if v, ok := lists[key]; ok {
		return v
	}
	return []string{}
}

// listOrError publishes a driver list from the map extraction, which is where the
// daemon reads it (an option value, not a list block).
func driverList(v *driverValue) []string {
	if v == nil {
		return []string{}
	}
	return v.values
}

// mustBool reads a bool scalar the merge has already validated. The error path is
// unreachable: validate() ran on every modelled declaration.
func mustBool(m map[string]string, key string) *bool {
	b, err := sbget(m, key)
	if err != nil {
		return nil
	}
	return b
}

// mustInt reads an int scalar the merge has already validated.
func mustInt(m map[string]string, key string) *int64 {
	n, err := siget(m, key)
	if err != nil {
		return nil
	}
	return n
}

func sget(m map[string]string, key string) *string {
	if v, ok := m[key]; ok {
		out := v
		return &out
	}
	return nil
}

func sbget(m map[string]string, key string) (*bool, error) {
	v, ok := m[key]
	if !ok {
		return nil, nil
	}
	b, err := parseBool(v)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", key, err)
	}
	return &b, nil
}

func siget(m map[string]string, key string) (*int64, error) {
	v, ok := m[key]
	if !ok {
		return nil, nil
	}
	n, err := parseInt(v)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", key, err)
	}
	return &n, nil
}

func parseBool(v string) (bool, error) {
	b, err := strconv.ParseBool(strings.TrimSpace(v))
	if err != nil {
		return false, fmt.Errorf("%q is not a boolean", v)
	}
	return b, nil
}

func parseInt(v string) (int64, error) {
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%q is not an integer", v)
	}
	return n, nil
}

// keyPresent is a Stat on a declared key path, never a read. A relative path is
// not stat'ed: it would resolve against the probe's working directory, which is
// the operator's host audited by accident.
func (s *scan) keyPresent(path *string) *bool {
	return s.pathPresent(path)
}

// pathPresent is a Stat on a declared absolute path.
func (s *scan) pathPresent(path *string) *bool {
	if path == nil || !strings.HasPrefix(*path, "/") {
		return nil
	}
	_, err := s.root.Stat(*path)
	switch {
	case err == nil:
		yes := true
		return &yes
	case errors.Is(err, fs.ErrNotExist):
		no := false
		return &no
	default:
		s.denied = append(s.denied, *path)
		return nil
	}
}

func nonNilPlugins(in []pluginDecl) []pluginDecl {
	if in == nil {
		return []pluginDecl{}
	}
	return in
}

func nonNilVolumes(in []hostVolume) []hostVolume {
	if in == nil {
		return []hostVolume{}
	}
	return in
}

func nonNilConsuls(in []consulDecl) []consulDecl {
	if in == nil {
		return []consulDecl{}
	}
	return in
}

func nonNilVaults(in []vaultDecl) []vaultDecl {
	if in == nil {
		return []vaultDecl{}
	}
	return in
}

func nonNilSinks(in []sinkDecl) []sinkDecl {
	if in == nil {
		return []sinkDecl{}
	}
	return in
}

func nonNilFilters(in []filterDecl) []filterDecl {
	if in == nil {
		return []filterDecl{}
	}
	return in
}
