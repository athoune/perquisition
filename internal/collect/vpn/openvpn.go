package vpn

import (
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/config"
	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/fsx"
)

// productOpenVPN is the product id of this ladder.
const productOpenVPN = "openvpn"

// openvpnFiles lists the configuration files of the product: the explicit
// paths first (a server is usually /etc/openvpn/server.conf, not a directory),
// then a bounded walk of the configuration directories, where *.conf is what
// OpenVPN itself reads.
func (r *run) openvpnFiles(p *config.VpnProduct) []string {
	seen := map[string]bool{}
	var files []string

	add := func(f string) {
		if !seen[f] {
			seen[f] = true
			files = append(files, f)
		}
	}

	for _, explicit := range p.ConfigPaths {
		rel := relPath(explicit)
		if _, err := r.ctx.Root.Stat(explicit); err != nil {
			// A missing /etc/openvpn/server.conf on a client host is normal: it
			// is `absent`, not a gap.
			r.addSource(srcConfig, rel, outcomeOf(err), nil, nil)
			continue
		}
		add(explicit)
	}

	for _, dir := range p.ConfigDirs {
		stats, err := fsx.Walk(r.ctx.Root, dir, fsx.WalkOptions{
			MaxDepth: r.cfg.Budget.MaxWalkDepth,
			MaxFiles: r.cfg.Budget.MaxConfigFiles,
		}, func(name string, _ fs.DirEntry) {
			if strings.HasSuffix(name, ".conf") {
				add(name)
			}
		})
		if err != nil {
			out := outcomeOf(err)
			r.addSource(srcConfig, relPath(dir), out, nil, nil)
			switch out {
			case outcomeDenied:
				r.addGap(engine.CodePermission, "%s is not readable without root: the configuration of %s is unknown", dir, p.Name)
			case outcomeAbsent:
			default:
				r.addGap(engine.CodeIncomplete, "%s is %s: the configuration of %s is unknown", dir, out, p.Name)
			}
			continue
		}
		if stats.Truncated {
			r.addGap(engine.CodeIncomplete,
				"%s: configuration walk stopped at %d files (our budget)", dir, r.cfg.Budget.MaxConfigFiles)
		}
		if stats.Unreadable > 0 {
			r.addGap(engine.CodeIncomplete,
				"%s: %d subdirector(ies) could not be read: some instances of %s are missing",
				dir, stats.Unreadable, p.Name)
		}
	}

	sort.Strings(files)
	return files
}

// collectOpenVPN answers the OpenVPN question. Unlike WireGuard, the
// configuration grammar states the role (mode server, client, remote), so the
// role is published with the directive that produced it.
func (r *run) collectOpenVPN() {
	p := r.product(productOpenVPN)
	if p == nil {
		return
	}
	tech := technology{Product: productOpenVPN, Instances: []instance{}}
	files := r.openvpnFiles(p)
	tech.Installed = len(files) > 0

	allow, redact := setOf(r.cfg.Publish), setOf(r.cfg.Redact)
	names := map[string]bool{}
	for _, file := range files {
		if len(tech.Instances) >= r.cfg.Budget.MaxInstances {
			r.addGap(engine.CodeIncomplete,
				"instance list truncated at %d (our budget): some OpenVPN instances are not reported",
				r.cfg.Budget.MaxInstances)
			break
		}
		b, ok := r.readConfig(file)
		if !ok {
			continue
		}
		inst, ok := r.parseOpenVPNConfig(p, file, b, allow, redact, names)
		if !ok {
			continue
		}
		tech.Instances = append(tech.Instances, inst)
	}

	if len(tech.Instances) > 0 {
		tech.Configured = true
	}
	if !tech.Installed {
		return
	}
	sort.Slice(tech.Instances, func(i, j int) bool { return tech.Instances[i].Name < tech.Instances[j].Name })
	r.technologies = append(r.technologies, tech)
}

// parseOpenVPNConfig turns one file into an instance.
func (r *run) parseOpenVPNConfig(p *config.VpnProduct, file string, b []byte, allow, redact map[string]bool, names map[string]bool) (instance, bool) {
	doc, includes := r.openVPNDocument(file, b, allow, redact)
	if doc.truncated {
		r.addGap(engine.CodeIncomplete,
			"%s exceeded %d directives (our budget): the instance may be incomplete",
			file, maxDirectivesPerFile)
	}
	if len(doc.sections) == 1 && len(doc.sections[0].pairs) == 0 {
		r.addNote("%s has no readable directive: not an OpenVPN configuration we can report", file)
		return instance{}, false
	}

	name := instanceName(file, names)
	inst := instance{
		Name:        name,
		ConfigPaths: append([]string{relPath(file)}, includes...),
		Evidence:    []string{"config"},
		Role:        roleUnknown,
		Auth:        authUnknown,
		Secrets:     []string{},
		Peers:       []peer{},
	}
	sort.Strings(inst.ConfigPaths)

	// Listen address, from the configuration only. When the file declares a
	// server without a port, the note says which default applies instead of
	// publishing a port the file never wrote down.
	if v, ok := doc.effective("port"); ok {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 65535 {
			proto := "udp"
			if v, ok := doc.effective("proto"); ok {
				proto = protoOf(v)
			}
			inst.Listen = &listen{Proto: proto, Port: n}
		} else {
			r.addNote("%s has port %q, which is not a port", file, prefix(v, 32))
		}
	} else if doc.mentions("server") || doc.modeIs("server") {
		r.addNote("%s declares a server without a port: OpenVPN's default is 1194/udp, published as no listen rather than as a guess", file)
	}

	// Device. Only a fully spelled name is used as an interface: `dev tun` is
	// OpenVPN's default device, not a fact about this host (SPECS.md §6.15).
	dev, hasDev := doc.effective("dev")
	if hasDev && validDeviceName(dev) && !strings.EqualFold(dev, "tun") && !strings.EqualFold(dev, "tap") {
		state, present := r.deviceState(dev)
		inst.Interface = strp(dev)
		inst.State = state
		if present {
			inst.Evidence = append(inst.Evidence, srcProc)
		}
	} else {
		inst.State = stateUnknown
		if hasDev {
			r.addNote("%s uses `dev %s`: the kernel device name is assigned at run time and is not inferred", file, dev)
		}
	}

	// Role, with the directive beside it. Two contradictory roles are a
	// conflict to publish, not something to average (§6.13 discipline).
	serverWhy := firstMention(doc, "mode server", "server", "tls-server")
	clientWhy := firstMention(doc, "client", "remote", "tls-client")
	switch {
	case serverWhy != "" && clientWhy != "":
		r.addNote("%s declares both %q and %q: the role is left unknown rather than picked", file, serverWhy, clientWhy)
	case serverWhy != "":
		inst.Role, inst.RoleEvidence = roleServer, strp(serverWhy)
	case clientWhy != "":
		inst.Role, inst.RoleEvidence = roleClient, strp(clientWhy)
	}

	// Authentication mode, from what the file references. The material itself
	// is never read.
	//
	// `ca` alone is not a local certificate: it is the bundle this side uses to
	// verify the peer, and a client with `ca` + `auth-user-pass` is password
	// authenticated, not "mixed". Only a keypair reference (cert/key) says this
	// side authenticates with a certificate.
	hasCert := doc.mentions("cert") || doc.mentions("key")
	hasPassword := doc.mentions("auth-user-pass")
	switch {
	case hasCert && hasPassword:
		inst.Auth = authMixed
	case hasCert:
		inst.Auth = authCertificate
	case hasPassword:
		inst.Auth = authPassword
	}
	if doc.mentions("key") {
		inst.Secrets = append(inst.Secrets, secretPrivateKey)
	}
	if hasPassword {
		inst.Secrets = append(inst.Secrets, secretPassword)
	}
	if doc.mentions("tls-auth") || doc.mentions("tls-crypt") {
		inst.Secrets = append(inst.Secrets, secretPSK)
	}

	// Peers. A `remote` is the one endpoint OpenVPN names in its configuration;
	// a server keeps its peers in the PKI, so its count comes from a
	// client-config-dir when one is declared, and the file names are never
	// published — they are client identities.
	for _, remote := range doc.allValues("remote") {
		if ep, ok := remoteEndpoint(remote); ok {
			inst.Peers = append(inst.Peers, peer{Endpoint: strp(ep), AllowedIPs: []string{}, Auth: inst.Auth})
		}
	}
	switch ccd, ok := doc.effective("client-config-dir"); {
	case len(inst.Peers) > 0:
		inst.PeerCount = intp(len(inst.Peers))
	case ok:
		inst.PeerCount = r.countClients(ccd)
	}

	// Runtime corroboration: a pid file proves a daemon is running, whatever
	// the device says. The pid itself is volatile and is never read.
	//
	// A pid file in *any* configured directory is the fact; a later directory
	// with none must not overwrite it, and an unexamined one (absent, or
	// unreadable) must not be read as "no pid file".
	for _, dir := range p.PidDirs {
		present, examined := r.pidFileIn(dir)
		if !examined {
			continue
		}
		if present {
			inst.PIDFilePresent = boolp(true)
			break
		}
		if inst.PIDFilePresent == nil {
			inst.PIDFilePresent = boolp(false)
		}
	}

	inst.Secrets = sortedUnique(inst.Secrets)
	inst.Evidence = sortedUnique(inst.Evidence)
	sortPeers(inst.Peers)
	return inst, true
}

// openVPNDocument parses a file and follows its `config`/`include` directives
// one level, inside the audited root, with a cycle guard. OpenVPN's own
// documentation allows nesting; one level is what an audit needs, and a deeper
// chain is announced as not followed rather than silently dropped.
func (r *run) openVPNDocument(file string, b []byte, allow, redact map[string]bool) (document, []string) {
	doc := parseDocument(b, allow, redact)
	includes := []string{}

	seen := map[string]bool{path.Clean(file): true}
	followed := 0
	for _, inc := range doc.allValues("config") {
		if followed >= r.cfg.Budget.MaxIncludes {
			r.addGap(engine.CodeIncomplete,
				"%s: include list truncated at %d (our budget)", file, r.cfg.Budget.MaxIncludes)
			break
		}
		target := inc
		if !strings.HasPrefix(target, "/") {
			target = path.Join(path.Dir(file), target)
		}
		target = path.Clean(target)
		if seen[target] || strings.HasPrefix(target, "..") {
			r.addNote("%s includes %s, which is a cycle or outside the audited tree: not followed", file, inc)
			continue
		}
		seen[target] = true
		ib, ok := r.readConfig(target)
		if !ok {
			continue
		}
		followed++
		includes = append(includes, relPath(target))
		sub := parseDocument(ib, allow, redact)
		if len(sub.allValues("config")) > 0 {
			r.addNote("%s: includes of includes are not followed (one level, by design)", target)
		}
		// Merge: the included directives belong to the same instance, and a
		// later file overrides an earlier one, as OpenVPN does.
		doc.sections = append(doc.sections, sub.sections...)
		doc.truncated = doc.truncated || sub.truncated
	}
	return doc, includes
}

// countClients counts the files of a client-config-dir. Only the count is
// published: the names are client identities, and a certificate-less server is
// exactly the place where they leak.
func (r *run) countClients(dir string) *int {
	if !strings.HasPrefix(dir, "/") || strings.Contains(dir, "..") {
		return nil
	}
	entries, err := r.ctx.Root.ReadDir(dir)
	if err != nil {
		r.addSource(srcConfig, relPath(dir), outcomeOf(err), nil, nil)
		return nil
	}
	n := 0
	for _, e := range entries {
		if !e.IsDir() {
			n++
		}
	}
	r.addSource(srcConfig, relPath(dir), outcomeRead, strp(strconv.Itoa(n)+" client files"), nil)
	return intp(n)
}

// pidFileIn reports whether dir holds a *.pid file, and whether the directory
// could be examined at all (a missing runtime directory is not evidence that
// the daemon is stopped).
func (r *run) pidFileIn(dir string) (present, examined bool) {
	entries, err := r.ctx.Root.ReadDir(dir)
	if err != nil {
		if outcomeOf(err) == outcomeDenied {
			// /run/openvpn is 0700 on several distributions: that is a real gap,
			// and reporting "no pid file" would be a wrong negative.
			r.addGap(engine.CodePermission, "%s is not readable without root: the running state of %s is unknown", dir, productOpenVPN)
		}
		r.addSource(srcConfig, relPath(dir), outcomeOf(err), nil, nil)
		return false, false
	}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".pid") {
			r.addSource(srcConfig, relPath(dir), outcomeRead, strp("pid file present"), nil)
			return true, true
		}
	}
	r.addSource(srcConfig, relPath(dir), outcomeRead, strp("no pid file"), nil)
	return false, true
}

// firstMention returns the first directive of the list the file mentions, for
// role_evidence: the verdict must be traceable to what the file actually says.
func firstMention(doc document, cands ...string) string {
	for _, c := range cands {
		if strings.Contains(c, " ") {
			parts := strings.Fields(c)
			if doc.modeIs(parts[1]) {
				return c
			}
			continue
		}
		if doc.mentions(c) {
			return c
		}
	}
	return ""
}

// instanceName labels an instance. Two files can share a basename across
// directories, and a duplicate hidden behind a suffix would be worse than a
// longer name.
func instanceName(file string, names map[string]bool) string {
	base := strings.TrimSuffix(path.Base(file), ".conf")
	if !names[base] {
		names[base] = true
		return base
	}
	long := strings.ReplaceAll(strings.TrimSuffix(relPath(file), ".conf"), "/", "_")
	names[long] = true
	return long
}

// remoteEndpoint turns `remote host [port] [proto]` into host:port. The port
// default is OpenVPN's own (1194), and it is applied only to a peer the file
// explicitly dials.
func remoteEndpoint(v string) (string, bool) {
	fields := strings.Fields(v)
	if len(fields) == 0 {
		return "", false
	}
	port := "1194"
	if len(fields) > 1 {
		if n, err := strconv.Atoi(fields[1]); err == nil && n > 0 && n <= 65535 {
			port = fields[1]
		}
	}
	return fields[0] + ":" + port, true
}

func boolp(b bool) *bool { return &b }
