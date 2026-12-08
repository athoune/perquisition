// The agent half: which server it talks to, how it authenticates, and where the
// tokens it obtains are written.
//
// This is the half where the audit value is. The server's file says which backend
// and which TLS paths an operator already knows; the agent's says whether TLS is
// verified, and which files on this disk receive a live Vault token.
package vault

import (
	"strings"

	"github.com/athoune/perquisition/internal/hclconf"
)

// agentModelled is the allowlist of agent settings this build models. A method's
// `config` block is consumed wholesale as key *names*, which is why its prefix is
// exempted in unmapped[].
var agentModelled = map[string]bool{
	"vault.address": true, "vault.namespace": true,
	"vault.ca_cert": true, "vault.ca_path": true,
	"vault.client_cert": true, "vault.client_key": true,
	"vault.tls_skip_verify": true, "vault.tls_server_name": true,
	"vault.retry.num_retries": true,

	"exit_after_auth": true, "pid_file": true,
	"log_level": true, "log_format": true, "log_file": true,
	"disable_keep_alives": true, "disable_idle_connections": true,

	"cache.use_auto_auth_token": true, "api_proxy.use_auto_auth_token": true,

	"template.source": true, "template.destination": true,
	"template.perms": true, "template.contents": true,

	"exec.command": true,

	"auto_auth.method.mount_path": true, "auto_auth.method.namespace": true,
	"auto_auth.method.wrap_ttl": true,
	"auto_auth.sink.wrap_ttl":   true, "auto_auth.sink.dh_type": true,
	"auto_auth.sink.dh_path": true, "auto_auth.sink.aad_env_var": true,
	"auto_auth.sink.config.path": true, "auto_auth.sink.config.mode": true,
}

func (s *scan) buildAgent(files []*fileDecl) *agentRow {
	m := mergeFiles(files, s.ctx.Config.Vault.Budget.MaxUnmapped)
	row := &agentRow{
		ConfigPaths: pathsOf(files),
		Format:      formatOf(files),
		Templates:   []templateDecl{},
	}
	d := &agentDecl{
		Vault: vaultTarget{
			Address:         m.str("vault.address"),
			Namespace:       m.str("vault.namespace"),
			CACert:          m.str("vault.ca_cert"),
			CAPath:          m.str("vault.ca_path"),
			ClientCert:      m.str("vault.client_cert"),
			ClientKey:       m.str("vault.client_key"),
			TLSSkipVerify:   m.boolean("vault.tls_skip_verify", &s.valueNotes),
			TLSServerName:   m.str("vault.tls_server_name"),
			RetryNumRetries: m.integer("vault.retry.num_retries", &s.valueNotes),
		},
		ExitAfterAuth:          m.boolean("exit_after_auth", &s.valueNotes),
		PidFile:                m.str("pid_file"),
		LogLevel:               m.str("log_level"),
		LogFormat:              m.str("log_format"),
		LogFile:                m.str("log_file"),
		DisableKeepAlives:      m.csv("disable_keep_alives"),
		DisableIdleConnections: m.csv("disable_idle_connections"),
	}
	row.Declared = d

	if st, ok := m.singleBlock("auto_auth", &s.valueNotes); ok {
		row.AutoAuth = s.autoAuthOf(st)
	}
	for _, st := range m.allBlocks("template") {
		row.Templates = append(row.Templates, s.templateOf(st, &s.valueNotes))
	}
	if st, ok := m.singleBlock("exec", &s.valueNotes); ok {
		row.Exec = execOf(st)
	}
	if st, ok := m.singleBlock("cache", &s.valueNotes); ok {
		row.Cache = &cacheDecl{UseAutoAuthToken: bodyStr(st.Body, "use_auto_auth_token")}
	}
	if st, ok := m.singleBlock("api_proxy", &s.valueNotes); ok {
		row.APIProxy = &cacheDecl{UseAutoAuthToken: bodyStr(st.Body, "use_auto_auth_token")}
	}

	row.Unmapped = m.unmapped(agentModelled, []string{"auto_auth.method.config."})
	if m.unmappedCut {
		s.valueNotes = append(s.valueNotes, "more than our "+
			itoa(s.ctx.Config.Vault.Budget.MaxUnmapped)+" unmodelled agent keys; unmapped[] is cut")
	}
	row.SecretRefs = m.secretRefs()
	s.conflicts = append(s.conflicts, m.conflicts...)
	return row
}

// autoAuthOf reads the method and the sinks. A method's config is published as
// its key names: `role_id` and `secret_id` live there, and `secret_id_file_path`
// is a reference an operator can act on rather than a byte.
func (s *scan) autoAuthOf(st stanza) *autoAuthBlock {
	out := &autoAuthBlock{Methods: []authMethod{}, Sinks: []sinkDecl{}}
	for _, mt := range blocks(st.Body, "method") {
		method := authMethod{
			Type:       pointerOf(mt.Type),
			MountPath:  bodyStr(mt.Body, "mount_path"),
			Namespace:  bodyStr(mt.Body, "namespace"),
			WrapTTL:    bodyStr(mt.Body, "wrap_ttl"),
			ConfigKeys: []string{},
		}
		if cfg, ok := first(mt.Body, "config"); ok && cfg.Kind == hclconf.KindObject {
			method.ConfigKeys = sortedKeys(cfg.Obj)
		}
		out.Methods = append(out.Methods, method)
	}
	for _, sk := range blocks(st.Body, "sink") {
		sink := sinkDecl{
			Type:      pointerOf(sk.Type),
			WrapTTL:   bodyStr(sk.Body, "wrap_ttl"),
			DHType:    bodyStr(sk.Body, "dh_type"),
			DHPath:    bodyStr(sk.Body, "dh_path"),
			AADEnvVar: bodyStr(sk.Body, "aad_env_var"),
		}
		if cfg, ok := first(sk.Body, "config"); ok && cfg.Kind == hclconf.KindObject {
			sink.Path = bodyStr(cfg.Obj, "path")
			sink.Mode = bodyStr(cfg.Obj, "mode")
		}
		out.Sinks = append(out.Sinks, sink)
	}
	return out
}

// templateOf reads one rendered template. The contents are never published: a
// rendered file holds secrets, the body is arbitrary text, and the audit is
// archived. Its size and the fact that it is inline are the facts.
func (s *scan) templateOf(st stanza, notes *[]string) templateDecl {
	out := templateDecl{
		Source:      bodyStr(st.Body, "source"),
		Destination: bodyStr(st.Body, "destination"),
		Perms:       bodyStr(st.Body, "perms"),
	}
	if v, ok := first(st.Body, "contents"); ok {
		out.Inline = true
		if text, ok := str(v); ok {
			n := int64(len(text))
			out.ContentsBytes = &n
		}
	}
	if src := out.Source; src != nil {
		out.SourcePresent = s.exists(*src)
	}
	if dst := out.Destination; dst != nil {
		out.DestinationPresent = s.exists(*dst)
		if out.Perms == nil {
			*notes = append(*notes, "template writing "+*dst+
				" declares no perms: the file does not say which mode the rendered secret gets")
		}
	}
	return out
}

// execOf reads process-supervisor mode. The program is published and the argv is
// not: it is arbitrary code and carries credentials more often than not.
func execOf(st stanza) *execDecl {
	out := &execDecl{}
	v, ok := first(st.Body, "command")
	if !ok {
		return out
	}
	switch v.Kind {
	case hclconf.KindScalar:
		fields := strings.Fields(v.Scalar)
		if len(fields) == 0 {
			return out
		}
		program := fields[0]
		n := len(fields) - 1
		out.Program, out.ArgsCount = &program, &n
	case hclconf.KindList:
		items, ok := scalarList(v)
		if !ok || len(items) == 0 {
			return out
		}
		program := items[0]
		n := len(items) - 1
		out.Program, out.ArgsCount = &program, &n
	}
	return out
}

func (r *agentRow) sort() {
	sortStrings(r.Unmapped)
	if r.Unmapped == nil {
		r.Unmapped = []string{}
	}
	sortSecretRefs(r.SecretRefs)
	if r.SecretRefs == nil {
		r.SecretRefs = []secretRef{}
	}
	sortSlice(r.Templates, func(a, b templateDecl) bool {
		if d := cmpStr(a.Source, b.Source); d != 0 {
			return d < 0
		}
		return cmpStr(a.Destination, b.Destination) < 0
	})
	if r.AutoAuth != nil {
		sortSlice(r.AutoAuth.Methods, func(a, b authMethod) bool {
			if d := cmpStr(a.Type, b.Type); d != 0 {
				return d < 0
			}
			return cmpStr(a.MountPath, b.MountPath) < 0
		})
		for i := range r.AutoAuth.Methods {
			sortStrings(r.AutoAuth.Methods[i].ConfigKeys)
			if r.AutoAuth.Methods[i].ConfigKeys == nil {
				r.AutoAuth.Methods[i].ConfigKeys = []string{}
			}
		}
		sortSlice(r.AutoAuth.Sinks, func(a, b sinkDecl) bool {
			if d := cmpStr(a.Type, b.Type); d != 0 {
				return d < 0
			}
			return cmpStr(a.Path, b.Path) < 0
		})
	}
}
