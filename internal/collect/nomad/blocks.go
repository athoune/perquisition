// The named blocks of SPECS.md §6.28: `plugin "docker"`, `host_volume "certs"`,
// `host_network "default"`, `audit { sink … filter … }`, `consul` and `vault`.
//
// Each is published one row per declaration, with the file that wrote it. The
// daemon's block merge differs per block — `plugin` replaces a non-empty `config`
// map whole, Consul and Vault blocks merge by `name` — and a probe that
// reimplemented those merges would be a second configuration engine. The reader
// gets both declarations and the file that wrote each.
package nomad

import (
	"fmt"
	"sort"
	"strings"

	"github.com/athoune/perquisition/internal/hclconf"
)

// extracted is one file's named blocks and client maps.
type extracted struct {
	plugins      []pluginDecl
	hostVolumes  []hostVolume
	hostNetworks map[string]bool
	metaKeys     map[string]bool
	optionKeys   map[string]bool
	chrootKeys   map[string]bool
	consuls      []consulDecl
	vaults       []vaultDecl
	sinks        []sinkDecl
	filters      []filterDecl
	secrets      map[string]bool

	// The two driver lists whose *values* are published (the rest of `options`
	// is a name). A map key is copied per key by the daemon, so the last
	// non-empty value is the effective one.
	driverAllow *driverValue
	driverDeny  *driverValue
}

// driverValue is one file's driver allowlist or denylist, kept with its path so
// a replaced one can be named in `ignored[]`.
type driverValue struct {
	values []string
	path   string
}

func newExtracted() extracted {
	return extracted{
		hostNetworks: map[string]bool{},
		metaKeys:     map[string]bool{},
		optionKeys:   map[string]bool{},
		chrootKeys:   map[string]bool{},
		secrets:      map[string]bool{},
	}
}

// threeLabels is the error for a block Nomad's decoder would not accept.
func oneLabel(v hclconf.Value, kind string) (string, error) {
	switch len(v.Labels) {
	case 1:
		return v.Labels[0], nil
	case 0:
		return "", fmt.Errorf("`%s` block has no label", kind)
	default:
		return "", fmt.Errorf("`%s` block has %d labels; Nomad reads one", kind, len(v.Labels))
	}
}

// extractBlocks reads one file's named blocks. A block that is not a block, or a
// value that is not the type its key requires, is an error: the agent refuses
// such a file too, and half a declaration is worse than a named refusal.
func extractBlocks(b hclconf.Body, path string) (extracted, error) {
	e := newExtracted()

	for _, v := range b["plugin"] {
		if v.Kind != hclconf.KindObject {
			return e, fmt.Errorf("`plugin` is not a block")
		}
		name, err := oneLabel(v, "plugin")
		if err != nil {
			return e, err
		}
		p := pluginDecl{Name: name, SourcePath: path, ConfigKeys: []string{}}
		args, ok, err := listAt(v.Obj, "args")
		if err != nil {
			return e, err
		}
		if ok {
			p.ArgsCount = len(args)
		}
		if cfg, ok := lastObject(v.Obj, "config"); ok {
			p.ConfigKeys = sortedKeys(cfg)
			if p.Enabled, err = boolAt(cfg, "enabled"); err != nil {
				return e, err
			}
			if p.AllowPrivileged, err = boolAt(cfg, "allow_privileged"); err != nil {
				return e, err
			}
		}
		e.plugins = append(e.plugins, p)
	}

	for _, cv := range b["client"] {
		if cv.Kind != hclconf.KindObject {
			return e, fmt.Errorf("`client` is not a block")
		}
		if err := extractClient(cv.Obj, path, &e); err != nil {
			return e, err
		}
	}

	for _, v := range b["consul"] {
		if v.Kind != hclconf.KindObject {
			return e, fmt.Errorf("`consul` is not a block")
		}
		c, err := buildConsul(v.Obj, path)
		if err != nil {
			return e, err
		}
		e.consuls = append(e.consuls, c)
		if hasScalar(v.Obj, "token") {
			e.secrets["consul.token"] = true
		}
		if hasScalar(v.Obj, "auth") {
			e.secrets["consul.auth"] = true
		}
	}

	for _, v := range b["vault"] {
		if v.Kind != hclconf.KindObject {
			return e, fmt.Errorf("`vault` is not a block")
		}
		vlt, err := buildVault(v.Obj, path)
		if err != nil {
			return e, err
		}
		e.vaults = append(e.vaults, vlt)
		if hasScalar(v.Obj, "token") {
			e.secrets["vault.token"] = true
		}
	}

	for _, v := range b["audit"] {
		if v.Kind != hclconf.KindObject {
			return e, fmt.Errorf("`audit` is not a block")
		}
		for _, sv := range v.Obj["sink"] {
			if sv.Kind != hclconf.KindObject {
				return e, fmt.Errorf("`audit.sink` is not a block")
			}
			sink, err := buildSink(sv, path)
			if err != nil {
				return e, err
			}
			e.sinks = append(e.sinks, sink)
		}
		for _, fv := range v.Obj["filter"] {
			if fv.Kind != hclconf.KindObject {
				return e, fmt.Errorf("`audit.filter` is not a block")
			}
			filter, err := buildFilter(fv, path)
			if err != nil {
				return e, err
			}
			e.filters = append(e.filters, filter)
		}
	}

	return e, nil
}

func extractClient(c hclconf.Body, path string, e *extracted) error {
	for _, mv := range c["meta"] {
		if mv.Kind != hclconf.KindObject {
			return fmt.Errorf("`client.meta` is not a block")
		}
		for k := range mv.Obj {
			e.metaKeys[k] = true
		}
	}
	for _, ov := range c["options"] {
		if ov.Kind != hclconf.KindObject {
			return fmt.Errorf("`client.options` is not a block")
		}
		for _, k := range sortedKeys(ov.Obj) {
			e.optionKeys[k] = true
			switch k {
			case "driver.allowlist":
				v, ok := lastScalar(ov.Obj, k)
				if ok {
					e.driverAllow = &driverValue{values: splitList(v), path: path}
				}
			case "driver.denylist":
				v, ok := lastScalar(ov.Obj, k)
				if ok {
					e.driverDeny = &driverValue{values: splitList(v), path: path}
				}
			}
		}
	}
	for _, ce := range c["chroot_env"] {
		if ce.Kind != hclconf.KindObject {
			return fmt.Errorf("`client.chroot_env` is not a block")
		}
		for k := range ce.Obj {
			e.chrootKeys[k] = true
		}
	}
	for _, hv := range c["host_volume"] {
		if hv.Kind != hclconf.KindObject {
			return fmt.Errorf("`client.host_volume` is not a block")
		}
		name, err := oneLabel(hv, "host_volume")
		if err != nil {
			return err
		}
		vol := hostVolume{Name: name, SourcePath: path}
		if vol.Path, err = stringAt(hv.Obj, "path"); err != nil {
			return err
		}
		if vol.ReadOnly, err = boolAt(hv.Obj, "read_only"); err != nil {
			return err
		}
		e.hostVolumes = append(e.hostVolumes, vol)
	}
	for _, hn := range c["host_network"] {
		if hn.Kind != hclconf.KindObject {
			return fmt.Errorf("`client.host_network` is not a block")
		}
		name, err := oneLabel(hn, "host_network")
		if err != nil {
			return err
		}
		e.hostNetworks[name] = true
	}
	return nil
}

func buildConsul(o hclconf.Body, path string) (consulDecl, error) {
	c := consulDecl{SourcePath: path}
	var err error
	if c.Name, err = stringAt(o, "name"); err != nil {
		return c, err
	}
	if c.Address, err = stringAt(o, "address"); err != nil {
		return c, err
	}
	if c.Namespace, err = stringAt(o, "namespace"); err != nil {
		return c, err
	}
	if c.AutoAdvertise, err = boolAt(o, "auto_advertise"); err != nil {
		return c, err
	}
	if c.ServerAutoJoin, err = boolAt(o, "server_auto_join"); err != nil {
		return c, err
	}
	if c.ClientAutoJoin, err = boolAt(o, "client_auto_join"); err != nil {
		return c, err
	}
	if c.ChecksUseAdvertise, err = boolAt(o, "checks_use_advertise"); err != nil {
		return c, err
	}
	if c.ServerServiceName, err = stringAt(o, "server_service_name"); err != nil {
		return c, err
	}
	if c.ClientServiceName, err = stringAt(o, "client_service_name"); err != nil {
		return c, err
	}
	if c.SSL, err = boolAt(o, "ssl"); err != nil {
		return c, err
	}
	if c.VerifySSL, err = boolAt(o, "verify_ssl"); err != nil {
		return c, err
	}
	if c.CAFile, err = stringAt(o, "ca_file"); err != nil {
		return c, err
	}
	if c.CertFile, err = stringAt(o, "cert_file"); err != nil {
		return c, err
	}
	if c.KeyFile, err = stringAt(o, "key_file"); err != nil {
		return c, err
	}
	if c.GRPCAddress, err = stringAt(o, "grpc_address"); err != nil {
		return c, err
	}
	return c, nil
}

func buildVault(o hclconf.Body, path string) (vaultDecl, error) {
	v := vaultDecl{SourcePath: path, DefaultIdentity: identityDecl{Aud: []string{}, ExtraClaimKeys: []string{}}}
	var err error
	if v.Name, err = stringAt(o, "name"); err != nil {
		return v, err
	}
	if v.Enabled, err = boolAt(o, "enabled"); err != nil {
		return v, err
	}
	if v.Address, err = stringAt(o, "address"); err != nil {
		return v, err
	}
	if v.Namespace, err = stringAt(o, "namespace"); err != nil {
		return v, err
	}
	if v.CreateFromRole, err = stringAt(o, "create_from_role"); err != nil {
		return v, err
	}
	if v.JWTAuthBackendPath, err = stringAt(o, "jwt_auth_backend_path"); err != nil {
		return v, err
	}
	if v.CAFile, err = stringAt(o, "ca_file"); err != nil {
		return v, err
	}
	if v.CAPath, err = stringAt(o, "ca_path"); err != nil {
		return v, err
	}
	if v.CertFile, err = stringAt(o, "cert_file"); err != nil {
		return v, err
	}
	if v.KeyFile, err = stringAt(o, "key_file"); err != nil {
		return v, err
	}
	if v.TLSServerName, err = stringAt(o, "tls_server_name"); err != nil {
		return v, err
	}
	if v.TLSSkipVerify, err = boolAt(o, "tls_skip_verify"); err != nil {
		return v, err
	}
	if id, ok := lastObject(o, "default_identity"); ok {
		if v.DefaultIdentity.Aud, _, err = listAt(id, "aud"); err != nil {
			return v, err
		}
		if v.DefaultIdentity.TTL, err = stringAt(id, "ttl"); err != nil {
			return v, err
		}
		if v.DefaultIdentity.Env, err = boolAt(id, "env"); err != nil {
			return v, err
		}
		if v.DefaultIdentity.File, err = boolAt(id, "file"); err != nil {
			return v, err
		}
		if v.DefaultIdentity.Filepath, err = stringAt(id, "filepath"); err != nil {
			return v, err
		}
		if claims, ok := lastObject(id, "extra_claims"); ok {
			v.DefaultIdentity.ExtraClaimKeys = sortedKeys(claims)
		}
	}
	return v, nil
}

func buildSink(v hclconf.Value, path string) (sinkDecl, error) {
	name, err := oneLabel(v, "audit.sink")
	if err != nil {
		return sinkDecl{}, err
	}
	s := sinkDecl{Name: name, SourcePath: path}
	if s.Type, err = stringAt(v.Obj, "type"); err != nil {
		return s, err
	}
	if s.DeliveryGuarantee, err = stringAt(v.Obj, "delivery_guarantee"); err != nil {
		return s, err
	}
	if s.Format, err = stringAt(v.Obj, "format"); err != nil {
		return s, err
	}
	if s.Mode, err = stringAt(v.Obj, "mode"); err != nil {
		return s, err
	}
	if s.Path, err = stringAt(v.Obj, "path"); err != nil {
		return s, err
	}
	if s.RotateBytes, err = intAt(v.Obj, "rotate_bytes"); err != nil {
		return s, err
	}
	if s.RotateDuration, err = stringAt(v.Obj, "rotate_duration"); err != nil {
		return s, err
	}
	if s.RotateMaxFiles, err = intAt(v.Obj, "rotate_max_files"); err != nil {
		return s, err
	}
	return s, nil
}

func buildFilter(v hclconf.Value, path string) (filterDecl, error) {
	name, err := oneLabel(v, "audit.filter")
	if err != nil {
		return filterDecl{}, err
	}
	f := filterDecl{Name: name, SourcePath: path, Endpoints: []string{}, Stages: []string{}, Operations: []string{}}
	if f.Type, err = stringAt(v.Obj, "type"); err != nil {
		return f, err
	}
	if f.Endpoints, _, err = listAt(v.Obj, "endpoints"); err != nil {
		return f, err
	}
	if f.Stages, _, err = listAt(v.Obj, "stages"); err != nil {
		return f, err
	}
	if f.Operations, _, err = listAt(v.Obj, "operations"); err != nil {
		return f, err
	}
	return f, nil
}

// absorb merges one file's blocks into the collection. A later driver list that
// is non-empty replaces the earlier one, and the earlier file is named in
// `ignored[]`: the daemon copies a map key, and a dropped value is the fact.
func (s *scan) absorb(o extracted) {
	s.extracted.plugins = append(s.extracted.plugins, o.plugins...)
	s.extracted.hostVolumes = append(s.extracted.hostVolumes, o.hostVolumes...)
	s.extracted.consuls = append(s.extracted.consuls, o.consuls...)
	s.extracted.vaults = append(s.extracted.vaults, o.vaults...)
	s.extracted.sinks = append(s.extracted.sinks, o.sinks...)
	s.extracted.filters = append(s.extracted.filters, o.filters...)
	for k := range o.hostNetworks {
		s.extracted.hostNetworks[k] = true
	}
	for k := range o.metaKeys {
		s.extracted.metaKeys[k] = true
	}
	for k := range o.optionKeys {
		s.extracted.optionKeys[k] = true
	}
	for k := range o.chrootKeys {
		s.extracted.chrootKeys[k] = true
	}
	for k := range o.secrets {
		s.extracted.secrets[k] = true
	}
	if o.driverAllow != nil {
		if prev := s.extracted.driverAllow; prev != nil {
			s.ignored = append(s.ignored, ignoredRow{Path: prev.path, Key: "client.options.driver.allowlist", Reason: reasonReplaced})
		}
		s.extracted.driverAllow = o.driverAllow
	}
	if o.driverDeny != nil {
		if prev := s.extracted.driverDeny; prev != nil {
			s.ignored = append(s.ignored, ignoredRow{Path: prev.path, Key: "client.options.driver.denylist", Reason: reasonReplaced})
		}
		s.extracted.driverDeny = o.driverDeny
	}
}

func splitList(s string) []string {
	out := []string{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	sort.Strings(out)
	return out
}

// lastScalar returns the last scalar occurrence of a key.
func lastScalar(o hclconf.Body, key string) (string, bool) {
	var out string
	found := false
	for _, v := range o[key] {
		if v.Kind == hclconf.KindScalar {
			out = v.Scalar
			found = true
		}
	}
	return out, found
}

func hasScalar(o hclconf.Body, key string) bool {
	_, ok := lastScalar(o, key)
	return ok
}

func stringAt(o hclconf.Body, key string) (*string, error) {
	v, ok := lastScalar(o, key)
	if !ok {
		return nil, nil
	}
	out := v
	return &out, nil
}

func boolAt(o hclconf.Body, key string) (*bool, error) {
	v, ok := lastScalar(o, key)
	if !ok {
		return nil, nil
	}
	b, err := parseBool(v)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", key, err)
	}
	return &b, nil
}

func intAt(o hclconf.Body, key string) (*int64, error) {
	v, ok := lastScalar(o, key)
	if !ok {
		return nil, nil
	}
	n, err := parseInt(v)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", key, err)
	}
	return &n, nil
}

// listAt returns a list value. A scalar is refused: `args = "-x"` is a file the
// agent would reject, and joining one value into a list would be a guess.
func listAt(o hclconf.Body, key string) ([]string, bool, error) {
	occurrences, ok := o[key]
	if !ok {
		return []string{}, false, nil
	}
	var out []string
	for _, v := range occurrences {
		if v.Kind != hclconf.KindList {
			return nil, false, fmt.Errorf("%s is not a list", key)
		}
		out = []string{}
		for _, item := range v.List {
			if item.Kind != hclconf.KindScalar {
				return nil, false, fmt.Errorf("%s holds a non-scalar element", key)
			}
			out = append(out, item.Scalar)
		}
	}
	return out, true, nil
}

// lastObject returns the last object occurrence of a key.
func lastObject(o hclconf.Body, key string) (hclconf.Body, bool) {
	var out hclconf.Body
	for _, v := range o[key] {
		if v.Kind == hclconf.KindObject {
			out = v.Obj
		}
	}
	return out, out != nil
}
