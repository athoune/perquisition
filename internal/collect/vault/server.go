// The server half: the merge of the files that declare `vault server`, and the
// storage the host would use.
package vault

import (
	"strings"

	"github.com/athoune/perquisition/internal/hclconf"
)

// The allowlist of server settings this build models. A leaf that is not here is
// published as a name in unmapped[] and never valued, which is what keeps an
// unmodelled credential from leaking by being forgotten.
var serverModelled = map[string]bool{
	"cluster_name": true, "api_addr": true, "cluster_addr": true,
	"ui": true, "disable_mlock": true,
	"default_lease_ttl": true, "max_lease_ttl": true,
	"log_level": true, "log_format": true, "log_file": true, "pid_file": true,
	"plugin_directory": true, "raw_storage_endpoint": true,
	"introspection_endpoint": true, "allow_audit_log_prefixing": true,
	"license_path": true,

	"storage.path": true, "storage.node_id": true,
	"storage.retry_join.leader_api_addr": true, "storage.retry_join.auto_join": true,
	"storage.retry_join.ca_file": true, "storage.retry_join.client_cert_file": true,
	"storage.retry_join.client_key_file": true,
	"ha_storage.path":                    true,

	"service_registration.address": true,

	"listener.address": true, "listener.cluster_address": true,
	"listener.tls_disable": true, "listener.tls_min_version": true,
	"listener.tls_max_version": true, "listener.tls_cert_file": true,
	"listener.tls_key_file": true, "listener.tls_client_ca_file": true,
	"listener.tls_require_and_verify_client_cert":       true,
	"listener.tls_disable_client_certs":                 true,
	"listener.proxy_protocol_behavior":                  true,
	"listener.x_forwarded_for_authorized_addrs":         true,
	"listener.telemetry.unauthenticated_metrics_access": true,
}

// sealParamNames are the seal parameters published as settings. Every other one
// is named in unmapped[]: the seal backends have forty between them, several are
// credentials (`pin`, `token`, `secret_access_key`) and the TLS material can be
// an inline PEM — which is why no `tls_*` parameter is listed here.
var sealParamNames = map[string]bool{
	"key_id": true, "kms_key_id": true, "key_name": true, "key_label": true, "hmac_key_label": true,
	"region": true, "endpoint": true, "mount_path": true, "address": true,
	"namespace": true, "lib": true, "slot": true, "mechanism": true,
	"project": true, "key_ring": true, "crypto_key": true, "vault_name": true,
	"tenant_id": true, "resource": true, "environment": true,
	"crypto_endpoint": true, "management_endpoint": true, "auth_type": true,
	"disable_renewal": true, "generate_key": true,
}

func (s *scan) buildServer(files []*fileDecl) *serverRow {
	m := mergeFiles(files, s.ctx.Config.Vault.Budget.MaxUnmapped)
	row := &serverRow{
		ConfigPaths: pathsOf(files),
		Format:      formatOf(files),
	}

	d := &serverDecl{
		ClusterName:            m.str("cluster_name"),
		APIAddr:                m.str("api_addr"),
		ClusterAddr:            m.str("cluster_addr"),
		UI:                     m.boolean("ui", &s.valueNotes),
		DisableMlock:           m.boolean("disable_mlock", &s.valueNotes),
		DefaultLeaseTTL:        m.str("default_lease_ttl"),
		MaxLeaseTTL:            m.str("max_lease_ttl"),
		LogLevel:               m.str("log_level"),
		LogFormat:              m.str("log_format"),
		LogFile:                m.str("log_file"),
		PidFile:                m.str("pid_file"),
		PluginDirectory:        m.str("plugin_directory"),
		RawStorageEndpoint:     m.boolean("raw_storage_endpoint", &s.valueNotes),
		IntrospectionEndpoint:  m.boolean("introspection_endpoint", &s.valueNotes),
		AllowAuditLogPrefixing: m.boolean("allow_audit_log_prefixing", &s.valueNotes),
		LicensePath:            m.str("license_path"),
		Listeners:              []listenerDecl{},
	}
	if d.PluginDirectory != nil {
		d.PluginDirectoryPresent = s.exists(*d.PluginDirectory)
	}
	if d.LicensePath != nil {
		d.LicensePresent = s.exists(*d.LicensePath)
	}

	if st, ok := m.singleBlock("storage", &s.valueNotes); ok {
		d.Storage = s.storageOf(st, &s.valueNotes)
	}
	if st, ok := m.singleBlock("ha_storage", &s.valueNotes); ok {
		d.HAStorage = &storageType{Type: pointerOf(typeOf(st, "ha_storage", &s.valueNotes))}
		if p := bodyStr(st.Body, "path"); p != nil {
			d.HAStorage.Path = p
		}
	}
	if st, ok := m.singleBlock("seal", &s.valueNotes); ok {
		d.Seal = s.sealOf(st, &s.valueNotes)
	}
	if st, ok := m.singleBlock("service_registration", &s.valueNotes); ok {
		d.ServiceRegistration = &serviceRegistration{
			Type:    pointerOf(typeOf(st, "service_registration", &s.valueNotes)),
			Address: bodyStr(st.Body, "address"),
		}
	}
	for _, st := range m.allBlocks("listener") {
		d.Listeners = append(d.Listeners, s.listenerOf(st, &s.valueNotes))
	}

	row.Declared = d
	// A go-discover string's credential parameters are written in clear in the
	// file. They are named like any other secret, keyed at the parameter that
	// carries them.
	if d.Storage != nil {
		for _, rj := range d.Storage.RetryJoin {
			for _, name := range rj.AutoJoinKeys {
				if secretKeys[name] {
					row.SecretRefs = append(row.SecretRefs, secretRef{
						Key:    "storage.retry_join.auto_join." + name,
						Source: "literal",
					})
				}
			}
		}
	}
	row.SecretRefs = append(row.SecretRefs, m.secretRefs()...)

	// What is not in unmapped[] is what this build consumed: the modelled
	// settings, the seal parameters it published, and the seal parameters it
	// named as secrets. A seal parameter it did neither for is named as
	// unmodelled — `tls_client_key` can be an inline PEM, so silence there would
	// be the wrong kind of quiet.
	modelled := make(map[string]bool, len(serverModelled))
	for k := range serverModelled {
		modelled[k] = true
	}
	if d.Seal != nil {
		for name := range d.Seal.Settings {
			modelled["seal."+name] = true
		}
		for _, ref := range row.SecretRefs {
			if strings.HasPrefix(ref.Key, "seal.") {
				modelled[ref.Key] = true
			}
		}
	}
	row.Unmapped = m.unmapped(modelled, nil)
	if m.unmappedCut {
		s.valueNotes = append(s.valueNotes, "more than our "+
			itoa(s.ctx.Config.Vault.Budget.MaxUnmapped)+" unmodelled server keys; unmapped[] is cut")
	}
	row.DataDir = s.dataDir(d.Storage)
	s.conflicts = append(s.conflicts, m.conflicts...)
	return row
}

// storageOf reads the one backend declaration. `type` is null when the block
// carries no label: Vault refuses such a file, and this build publishes the
// absence instead of inventing a backend.
func (s *scan) storageOf(st stanza, notes *[]string) *storageDecl {
	out := &storageDecl{
		Type:      pointerOf(typeOf(st, "storage", notes)),
		Path:      bodyStr(st.Body, "path"),
		NodeID:    bodyStr(st.Body, "node_id"),
		RetryJoin: []retryJoin{},
	}
	for _, rj := range blocks(st.Body, "retry_join") {
		out.RetryJoin = append(out.RetryJoin, s.retryJoinOf(rj, notes))
	}
	return out
}

// retryJoinOf reads a raft join target. `auto_join` is a go-discover string, and
// it carries `secret_access_key=` in the documented examples: the provider and
// the parameter *names* are published, the string never is.
func (s *scan) retryJoinOf(st stanza, notes *[]string) retryJoin {
	out := retryJoin{
		LeaderAPIAddr:  bodyStr(st.Body, "leader_api_addr"),
		AutoJoinKeys:   []string{},
		CAFile:         bodyStr(st.Body, "ca_file"),
		ClientCertFile: bodyStr(st.Body, "client_cert_file"),
		ClientKeyFile:  bodyStr(st.Body, "client_key_file"),
	}
	if key := out.ClientKeyFile; key != nil {
		out.ClientKeyPresent = s.exists(*key)
	}
	if raw := bodyStr(st.Body, "auto_join"); raw != nil {
		out.AutoJoinProvider, out.AutoJoinKeys = parseAutoJoin(*raw)
	}
	return out
}

// parseAutoJoin splits a go-discover string into its provider value and the names
// of the parameters it sets. A parameter in secretKeys is credential material the
// file wrote in clear; it is named, never published.
func parseAutoJoin(s string) (*string, []string) {
	var provider *string
	keys := []string{}
	seen := map[string]bool{}
	for _, tok := range strings.Fields(s) {
		name, value, ok := strings.Cut(tok, "=")
		if !ok || name == "" {
			continue
		}
		if name == "provider" {
			v := value
			provider = &v
			continue
		}
		if !seen[name] {
			seen[name] = true
			keys = append(keys, name)
		}
	}
	return provider, keys
}

func (s *scan) sealOf(st stanza, notes *[]string) *sealDecl {
	out := &sealDecl{
		Type:     pointerOf(typeOf(st, "seal", notes)),
		Settings: map[string]string{},
	}
	all := map[string]hclconf.Value{}
	leaves(st.Body, all)
	for _, name := range sortedKeys(all) {
		if !sealParamNames[name] {
			continue
		}
		if v, ok := str(all[name]); ok {
			out.Settings[name] = v
		}
	}
	return out
}

func (s *scan) listenerOf(st stanza, notes *[]string) listenerDecl {
	out := listenerDecl{
		XForwardedForAuthorized: []string{},
	}
	out.Type = pointerOf(typeOf(st, "listener", notes))
	out.Address = bodyStr(st.Body, "address")
	out.ClusterAddress = bodyStr(st.Body, "cluster_address")
	out.TLSDisabled = bodyBool(st.Body, "tls_disable", notes, "listener.tls_disable")
	out.TLSMinVersion = bodyStr(st.Body, "tls_min_version")
	out.TLSMaxVersion = bodyStr(st.Body, "tls_max_version")
	out.CertFile = bodyStr(st.Body, "tls_cert_file")
	if p := out.CertFile; p != nil {
		out.CertPresent = s.exists(*p)
	}
	out.KeyFile = bodyStr(st.Body, "tls_key_file")
	if p := out.KeyFile; p != nil {
		out.KeyPresent = s.exists(*p)
	}
	out.ClientCAFile = bodyStr(st.Body, "tls_client_ca_file")
	out.RequireClientCert = bodyBool(st.Body, "tls_require_and_verify_client_cert", notes,
		"listener.tls_require_and_verify_client_cert")
	out.DisableClientCerts = bodyBool(st.Body, "tls_disable_client_certs", notes,
		"listener.tls_disable_client_certs")
	out.ProxyProtocolBehavior = bodyStr(st.Body, "proxy_protocol_behavior")
	if v, ok := first(st.Body, "x_forwarded_for_authorized_addrs"); ok {
		if items, ok := listOrCSV(v); ok {
			out.XForwardedForAuthorized = items
		}
	}
	for _, tel := range blocks(st.Body, "telemetry") {
		out.UnauthenticatedMetrics = bodyBool(tel.Body, "unauthenticated_metrics_access", notes,
			"listener.telemetry.unauthenticated_metrics_access")
	}
	return out
}

// dataDir inspects the store only when it is local. A remote backend answers
// `null`, and that absence is the finding: this host holds no Vault state.
func (s *scan) dataDir(st *storageDecl) *dataDir {
	if st == nil || st.Type == nil || st.Path == nil {
		return nil
	}
	path := *st.Path
	switch *st.Type {
	case "raft":
		return s.raftDir(path)
	case "file":
		return s.fileDir(path)
	}
	return nil
}

func (s *scan) raftDir(path string) *dataDir {
	dd := &dataDir{Path: path}
	if !s.root.IsDir(path) {
		return dd
	}
	dd.Present = true
	dd.VaultDBBytes = sizeOf(s, path+"/vault.db")
	dd.RaftDBBytes = sizeOf(s, path+"/raft/raft.db")
	dd.WALPresent = s.root.IsDir(path + "/raft/wal")

	// A successful read is the presence: Vault creates `node-id` when it assigns
	// a GUID at initialization, and an empty one is a file it created and has not
	// filled. Only a value we cut at our cap is refused, and it is named as ours.
	if raw, truncated, err := s.root.ReadFileLimited(path+"/node-id", 64); err == nil {
		dd.NodeIDPresent = true
		switch {
		case truncated:
			s.valueNotes = append(s.valueNotes,
				path+"/node-id exceeded our 64-byte read; the effective node id is not published")
		default:
			if v := strings.TrimSpace(string(raw)); v != "" {
				dd.NodeIDEffective = &v
			}
		}
	}
	return dd
}

// fileDir counts the `file` backend's top-level entries. Its object layout has no
// name we could publish, so a count says "this store is not empty" without
// claiming a parse.
func (s *scan) fileDir(path string) *dataDir {
	dd := &dataDir{Path: path}
	if !s.root.IsDir(path) {
		return dd
	}
	dd.Present = true
	entries, err := s.root.ReadDir(path)
	if err != nil {
		return dd
	}
	n := int64(len(entries))
	dd.Entries = &n
	cap := s.ctx.Config.Vault.Budget.MaxDirEntries
	if len(entries) > cap {
		n = int64(cap)
		dd.Entries = &n
		dd.Truncated = true
		s.budget = append(s.budget, "the file backend has more than our "+
			itoa(cap)+" entry listing cap; the count is ours, not the store's")
	}
	return dd
}

// server sort: listeners by (type, address), and every array in a row is sorted
// or non-nil.
func (r *serverRow) sort() {
	sortStrings(r.Unmapped)
	if r.Unmapped == nil {
		r.Unmapped = []string{}
	}
	sortSecretRefs(r.SecretRefs)
	if r.SecretRefs == nil {
		r.SecretRefs = []secretRef{}
	}
	if r.Declared != nil {
		d := r.Declared
		sortListeners(d.Listeners)
		if d.Listeners == nil {
			d.Listeners = []listenerDecl{}
		}
		if d.Storage != nil {
			sortRetryJoin(d.Storage.RetryJoin)
			if d.Storage.RetryJoin == nil {
				d.Storage.RetryJoin = []retryJoin{}
			}
		}
		if d.Seal != nil && d.Seal.Settings == nil {
			d.Seal.Settings = map[string]string{}
		}
	}
}

func sortListeners(list []listenerDecl) {
	sortSlice(list, func(a, b listenerDecl) bool {
		if d := cmpStr(a.Type, b.Type); d != 0 {
			return d < 0
		}
		if d := cmpStr(a.Address, b.Address); d != 0 {
			return d < 0
		}
		return cmpStr(a.ClusterAddress, b.ClusterAddress) < 0
	})
	for i := range list {
		sortStrings(list[i].XForwardedForAuthorized)
		if list[i].XForwardedForAuthorized == nil {
			list[i].XForwardedForAuthorized = []string{}
		}
	}
}

func sortRetryJoin(list []retryJoin) {
	sortSlice(list, func(a, b retryJoin) bool {
		if d := cmpStr(a.LeaderAPIAddr, b.LeaderAPIAddr); d != 0 {
			return d < 0
		}
		if d := cmpStr(a.AutoJoinProvider, b.AutoJoinProvider); d != 0 {
			return d < 0
		}
		return cmpStr(a.CAFile, b.CAFile) < 0
	})
	for i := range list {
		sortStrings(list[i].AutoJoinKeys)
		if list[i].AutoJoinKeys == nil {
			list[i].AutoJoinKeys = []string{}
		}
	}
}
