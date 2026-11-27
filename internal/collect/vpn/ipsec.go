package vpn

import (
	"fmt"
	"io/fs"
	"sort"
	"strings"

	"github.com/athoune/perquisition/internal/config"
	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/fsx"
)

// productIPsec is the product id of this ladder.
const productIPsec = "ipsec"

// collectIPsec answers the IPsec question from configuration alone. strongSwan
// and Libreswan share /etc/ipsec.conf; the security associations themselves are
// visible only through `ip xfrm state`, which is exec and deferred (§12), so
// every state is `unknown` and the note says why.
func (r *run) collectIPsec() {
	p := r.product(productIPsec)
	if p == nil {
		return
	}
	tech := technology{Product: productIPsec, Instances: []instance{}}

	// found tracks whether any artefact exists at all: a product nobody
	// installed gets no entry in technologies[] (§6.15).
	found := false

	// The implementation is only claimed when its own files exist: strongSwan
	// and Libreswan read the same ipsec.conf, so "not strongSwan" is not
	// "Libreswan" (SPECS.md §1.7).
	if impl := r.ipsecImplementation(p); impl != "" {
		tech.Implementation = strp(impl)
		found = true
	}

	// /etc/ipsec.secrets: presence and mode, never content.
	if p.SecretsFile != "" {
		info, err := r.ctx.Root.Stat(p.SecretsFile)
		if err != nil {
			r.addSource(srcConfig, relPath(p.SecretsFile), outcomeOf(err), nil, nil)
		} else {
			found = true
			r.addSource(srcConfig, relPath(p.SecretsFile), outcomeRead, strp("present"),
				strp(fmt.Sprintf("mode %04o, content never read", info.Mode().Perm())))
		}
	}

	files := r.ipsecFiles(p)
	tech.Installed = len(files) > 0
	found = found || tech.Installed

	allow, redact := setOf(r.cfg.Publish), setOf(r.cfg.Redact)
	names := map[string]bool{}
	for _, file := range files {
		if len(tech.Instances) >= r.cfg.Budget.MaxInstances {
			r.addGap(engine.CodeIncomplete,
				"instance list truncated at %d (our budget): some IPsec connections are not reported",
				r.cfg.Budget.MaxInstances)
			break
		}
		b, ok := r.readConfig(file)
		if !ok {
			continue
		}
		doc := parseDocument(b, allow, redact)
		if doc.truncated {
			r.addGap(engine.CodeIncomplete,
				"%s exceeded %d directives (our budget): its connections may be incomplete",
				file, maxDirectivesPerFile)
		}
		for _, conn := range connBlocks(doc) {
			if len(tech.Instances) >= r.cfg.Budget.MaxInstances {
				break
			}
			inst, ok := r.ipsecConn(file, conn, names)
			if ok {
				tech.Instances = append(tech.Instances, inst)
			}
		}
	}

	if len(tech.Instances) > 0 {
		tech.Configured = true
	}

	// /proc/net/xfrm_stat is the only runtime evidence available without exec:
	// it proves the kernel has negotiated *something*, never which connection.
	if !r.ctx.Offline {
		if active, examined := r.xfrmActivity(); examined {
			value := "zero"
			if active {
				value = "nonzero"
			}
			r.addSource(srcProc, "proc/net/xfrm_stat", outcomeRead, strp(value), nil)
			r.addNote("IPsec SAs require `ip xfrm state` (exec) — deferred (§12); xfrm counters show activity, not which tunnel")
		}
	}

	if !found {
		return
	}
	sort.Slice(tech.Instances, func(i, j int) bool { return tech.Instances[i].Name < tech.Instances[j].Name })
	r.technologies = append(r.technologies, tech)
}

// ipsecFiles lists /etc/ipsec.conf, the extra *.conf under /etc/ipsec.d, and
// the product's own configuration files. The walk prunes skip_dirs, so
// /etc/ipsec.d/private is never listed — not even its file names.
func (r *run) ipsecFiles(p *config.VpnProduct) []string {
	seen := map[string]bool{}
	var files []string
	add := func(f string) {
		if !seen[f] {
			seen[f] = true
			files = append(files, f)
		}
	}

	for _, explicit := range p.ConfigPaths {
		if _, err := r.ctx.Root.Stat(explicit); err != nil {
			r.addSource(srcConfig, relPath(explicit), outcomeOf(err), nil, nil)
			continue
		}
		add(explicit)
	}

	for _, dir := range p.ConfigDirs {
		stats, err := fsx.Walk(r.ctx.Root, dir, fsx.WalkOptions{
			MaxDepth: r.cfg.Budget.MaxWalkDepth,
			MaxFiles: r.cfg.Budget.MaxConfigFiles,
			SkipDirs: p.SkipDirs,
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
				"%s: %d subdirector(ies) could not be read: some connections are missing", dir, stats.Unreadable)
		}
	}

	sort.Strings(files)
	return files
}

// ipsecImplementation names the daemon only when its own artefacts exist.
func (r *run) ipsecImplementation(p *config.VpnProduct) string {
	for _, f := range []string{"/etc/strongswan.conf", "/etc/strongswan.d"} {
		if r.ctx.Root.Exists(f) {
			return "strongswan"
		}
	}
	return ""
}

// connBlocks groups a flat ipsec.conf into connections. The grammar is one
// directive per line with a leading indent, and `conn <name>` opens a block —
// a directive with a value, not a heading, so the shared parser cannot split it
// for us.
//
// Each block rebuilds its own `seen` set, because a connection's decisions
// (`authby`, `leftcert`) are made per block: a global set would attribute one
// connection's certificate to its neighbour.
func connBlocks(doc document) []section {
	var out []section
	for _, s := range doc.sections {
		for _, pair := range s.pairs {
			if pair.key == "conn" {
				out = append(out, section{name: pair.value, seen: map[string]bool{}})
				continue
			}
			if len(out) == 0 {
				// Directives before any `conn` (config setup) are not a
				// connection and are not reported as one.
				continue
			}
			// Index, not a pointer: appending may reallocate the slice.
			last := &out[len(out)-1]
			last.pairs = append(last.pairs, pair)
			last.seen[pair.key] = true
		}
	}
	return out
}

// ipsecConn turns one conn block into an instance.
func (r *run) ipsecConn(file string, conn section, names map[string]bool) (instance, bool) {
	if conn.name == "%default" {
		r.addNote("%s: conn %%default is a defaults template, not a connection", file)
		return instance{}, false
	}

	inst := instance{
		Name:        instanceName(conn.name, names),
		ConfigPaths: []string{relPath(file)},
		Interface:   nil,
		// No SA is readable without exec: the state is unknown, never "down".
		State:    stateUnknown,
		Evidence: []string{"config"},
		Role:     roleUnknown,
		Auth:     authUnknown,
		Secrets:  []string{},
		Peers:    []peer{},
	}

	left, _ := conn.value("left")
	right, _ := conn.value("right")
	leftSub, _ := conn.value("leftsubnet")
	rightSub, _ := conn.value("rightsubnet")
	auto, _ := conn.value("auto")
	authby, _ := conn.value("authby")

	// The peer is the other side, published as written: `%any` is the most
	// useful value in the file and normalising it would destroy it.
	endpoint := right
	if right == "" {
		endpoint = left
	}
	var allowed []string
	if leftSub != "" {
		allowed = append(allowed, leftSub)
	}
	if rightSub != "" {
		allowed = append(allowed, rightSub)
	}
	if endpoint != "" {
		inst.Peers = append(inst.Peers, peer{
			Endpoint:   strp(endpoint),
			AllowedIPs: sortedUnique(allowed),
			Auth:       authUnknown,
		})
		inst.PeerCount = intp(1)
	}

	anyPeer := isWildcard(left) || isWildcard(right)
	switch {
	case anyPeer && auto == "add":
		inst.Role = roleServer
		inst.RoleEvidence = strp(fmt.Sprintf("%s and auto=add", wildcardKeyword(left, right)))
	case !anyPeer && auto == "start" && leftSub != "" && rightSub != "":
		inst.Role = rolePeer
		inst.RoleEvidence = strp("auto=start between two explicit subnets")
	case !anyPeer && auto == "start":
		inst.Role = roleClient
		inst.RoleEvidence = strp("auto=start with an explicit remote")
	}

	// Authentication. `authby` is the explicit statement and wins; a certificate
	// reference is the next best evidence, and EAP comes last.
	switch {
	case authby == "secret" || authby == "psk":
		inst.Auth = authPSK
		inst.Secrets = append(inst.Secrets, secretPSK)
	case conn.has("leftcert") || conn.has("rightcert") || authby == "pubkey":
		inst.Auth = authCertificate
	case strings.HasPrefix(authby, "eap"):
		inst.Auth = authEAP
	}
	for i := range inst.Peers {
		inst.Peers[i].Auth = inst.Auth
	}

	inst.Secrets = sortedUnique(inst.Secrets)
	sortPeers(inst.Peers)
	return inst, true
}

// isWildcard reports an address that accepts any peer.
func isWildcard(addr string) bool {
	switch strings.TrimSpace(addr) {
	case "%any", "0.0.0.0", "::", "%any4", "%any6":
		return true
	}
	return false
}

// wildcardKeyword names the directive the verdict rests on.
func wildcardKeyword(left, right string) string {
	switch {
	case isWildcard(right):
		return "right=%any"
	case isWildcard(left):
		return "left=%any"
	default:
		return "a wildcard address"
	}
}

// xfrmActivity reads /proc/net/xfrm_stat. Only the presence of counters is
// published, never their values: those change between two runs of the same
// audit, and data must be deterministic (SPECS.md §1.6).
func (r *run) xfrmActivity() (active, examined bool) {
	b, _, err := r.ctx.Root.ReadFileLimited("/proc/net/xfrm_stat", maxProcNetBytes)
	if err != nil {
		r.addSource(srcProc, "proc/net/xfrm_stat", outcomeOf(err), nil, nil)
		return false, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		if fields[1] != "0" {
			return true, true
		}
	}
	return false, true
}
