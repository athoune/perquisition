package vpn

import (
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/athoune/perquisition/internal/engine"
)

// keyPrefixLen is how much of a public key is published: enough to correlate
// two artefacts, not a complete identifier (SPECS.md §6.15).
const keyPrefixLen = 11

// collectWireGuard answers the WireGuard question. The kernel module has no
// daemon and no state file: the configuration is the source of every fact
// except the device state, and the interface name is the configuration's own
// basename (wg0.conf → wg0). Nothing here inspects an interface *kind*, which
// is why no netlink is needed.
func (r *run) collectWireGuard() {
	p := r.product(productWireGuard)
	if p == nil {
		return
	}
	tech := technology{Product: productWireGuard, Instances: []instance{}}

	// The module proves the product is installed even with no configuration.
	// In --root mode /sys does not exist, and reporting "absent" would be a
	// claim about the image that cannot be made from an image.
	if p.Module != "" {
		switch {
		case r.ctx.Offline:
			r.addSource(srcSysfs, relPath(p.Module), outcomeNotAttempted, nil,
				strp("offline mode: runtime data unavailable"))
		default:
			if _, err := r.ctx.Root.Stat(p.Module); err != nil {
				r.addSource(srcSysfs, relPath(p.Module), outcomeOf(err), nil, nil)
			} else {
				tech.Installed = true
				r.addSource(srcSysfs, relPath(p.Module), outcomeRead, strp("present"), nil)
			}
		}
	}

	allow, redact := setOf(r.cfg.Publish), setOf(r.cfg.Redact)
	for _, file := range r.configFiles(p) {
		if len(tech.Instances) >= r.cfg.Budget.MaxInstances {
			r.addGap(engine.CodeIncomplete,
				"instance list truncated at %d (our budget): some WireGuard tunnels are not reported",
				r.cfg.Budget.MaxInstances)
			break
		}
		b, ok := r.readConfig(file)
		if !ok {
			continue
		}
		inst, ok := r.parseWireGuardConfig(file, b, allow, redact)
		if !ok {
			continue
		}
		tech.Instances = append(tech.Instances, inst)
	}

	if len(tech.Instances) > 0 {
		tech.Configured = true
		tech.Installed = true
	}
	if !tech.Installed {
		// No module and no configuration: the product is absent, and its
		// absence is already published in sources[] as `absent`. A row of
		// installed:false here would read as an answer (SPECS.md §6.15).
		return
	}

	sort.Slice(tech.Instances, func(i, j int) bool {
		return tech.Instances[i].Name < tech.Instances[j].Name
	})
	r.technologies = append(r.technologies, tech)
}

// parseWireGuardConfig turns one wg-quick style file into an instance.
//
// A *.conf that carries neither [Interface] nor [Peer] is not a WireGuard
// configuration (a directory can hold anything): it is skipped with a note,
// never reported as an instance with invented fields.
func (r *run) parseWireGuardConfig(file string, b []byte, allow, redact map[string]bool) (instance, bool) {
	doc := parseDocument(b, allow, redact)
	if doc.truncated {
		r.addGap(engine.CodeIncomplete,
			"%s exceeded %d directives (our budget): its instances may be incomplete",
			file, maxDirectivesPerFile)
	}

	ifaces := doc.named("interface")
	peers := doc.named("peer")
	if len(ifaces) == 0 && len(peers) == 0 {
		r.addNote("%s has no [Interface] or [Peer] section: not a WireGuard configuration", file)
		return instance{}, false
	}

	name := strings.TrimSuffix(path.Base(file), ".conf")
	if !validDeviceName(name) {
		r.addNote("%s does not name a usable interface: the instance is reported without a device", file)
	}

	inst := instance{
		Name:        name,
		ConfigPaths: []string{relPath(file)},
		Evidence:    []string{"config"},
		Role:        roleUnknown,
		Auth:        authUnknown,
		Secrets:     []string{},
		Peers:       []peer{},
	}

	// Interface block. wg-quick allows exactly one; a second one is a broken
	// file, and merging them would invent a tunnel nobody configured.
	iface := section{}
	if len(ifaces) > 0 {
		iface = ifaces[0]
		if len(ifaces) > 1 {
			r.addNote("%s declares %d [Interface] sections; only the first is reported", file, len(ifaces))
		}
	}
	if port, ok := iface.value("listenport"); ok {
		if n, err := strconv.Atoi(port); err == nil && n > 0 && n <= 65535 {
			inst.Listen = &listen{Proto: "udp", Port: n}
		} else {
			r.addNote("%s has ListenPort = %q, which is not a port", file, prefix(port, 32))
		}
	}
	if iface.has("privatekey") {
		inst.Secrets = append(inst.Secrets, secretPrivateKey)
		inst.Auth = authPublicKey
	}

	// Device state. The name is the file's basename; the kernel either has it
	// or not, and a configured tunnel with no device is a finding ("declared,
	// not mounted"), not an error (SPECS.md §6.15).
	if state, present := r.deviceState(name); validDeviceName(name) {
		inst.Interface = strp(name)
		inst.State = state
		if present {
			inst.Evidence = append(inst.Evidence, srcProc)
		}
	} else {
		inst.State = stateUnknown
	}

	// Peers. peer_count is what the file declares, peers[] is what we publish:
	// a capped list must not look like a small mesh.
	total := 0
	for _, ps := range peers {
		total++
		if len(inst.Peers) >= r.cfg.Budget.MaxPeers {
			inst.PeersTruncated = true
			continue
		}
		inst.Peers = append(inst.Peers, r.wireGuardPeer(file, ps))
	}
	inst.PeerCount = intp(total)
	if inst.PeersTruncated {
		r.addGap(engine.CodeIncomplete,
			"%s: peer list truncated at %d (our budget), %d peers declared",
			file, r.cfg.Budget.MaxPeers, total)
	}

	// Authentication: a public key alone, or mixed when any peer also carries a
	// pre-shared key. A peer with neither is reported as unknown, not assumed.
	for _, ps := range peers {
		if ps.has("presharedkey") {
			inst.Auth = authMixed
			inst.Secrets = append(inst.Secrets, secretPSK)
			break
		}
	}

	// Role. WireGuard is symmetric: "server" and "client" would both be a
	// guess. A port to listen on plus a peer we reach is the fact that matters,
	// and it is published as `peer` with the evidence beside it.
	if inst.Listen != nil && anyEndpoint(inst.Peers) {
		inst.Role = rolePeer
		inst.RoleEvidence = strp("ListenPort and peer endpoints")
	}

	inst.Secrets = sortedUnique(inst.Secrets)
	inst.Evidence = sortedUnique(inst.Evidence)
	sortPeers(inst.Peers)
	return inst, true
}

// wireGuardPeer builds one peer entry from its [Peer] block.
func (r *run) wireGuardPeer(file string, ps section) peer {
	p := peer{Auth: authUnknown, AllowedIPs: []string{}}

	if ep, ok := ps.value("endpoint"); ok && ep != "" {
		p.Endpoint = strp(ep)
	}

	if ips, ok := ps.value("allowedips"); ok {
		var out []string
		for _, ip := range strings.Split(ips, ",") {
			if ip = strings.TrimSpace(ip); ip != "" {
				out = append(out, ip)
			}
		}
		p.AllowedIPs = sortedUnique(out)
	}

	if pk, ok := ps.value("publickey"); ok && pk != "" {
		p.PublicKeyPrefix = strp(prefix(pk, keyPrefixLen))
		p.Auth = authPublicKey
	}
	if ps.has("presharedkey") && p.Auth == authPublicKey {
		p.Auth = authMixed
	}

	if p.Endpoint == nil && p.PublicKeyPrefix == nil {
		// A [Peer] with no key and no endpoint cannot be dialled by anyone; it
		// is still a declared peer, and the note says what was missing.
		r.addNote("%s: a [Peer] declares neither Endpoint nor PublicKey", file)
	}
	return p
}

func anyEndpoint(peers []peer) bool {
	for _, p := range peers {
		if p.Endpoint != nil {
			return true
		}
	}
	return false
}
