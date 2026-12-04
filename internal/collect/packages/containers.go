package packages

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"path/filepath"
	"sort"

	"github.com/athoune/perquisition/internal/dockerapi"
	"github.com/athoune/perquisition/internal/engine"
)

// Container inventory bound. The API itself is bounded by internal/dockerapi:
// one response, one dial, one timeout, shared with the containers collector
// (§6.18) so the two cannot disagree about what "the API budget" means.
const maxContainers = 1000

// dockerListEntry is the subset of GET /containers/json this collector reads:
// the id, and nothing else. This collector needs to know *which* merged roots to
// open, not what the container is called — the inventory, the name and the
// image belong to §6.18, which asks the same daemon the same question.
type dockerListEntry struct {
	ID string `json:"Id"`
}

// dockerInspect is the subset of GET /containers/{id}/json this collector
// reads: the overlay MergedDir, which is where the container's package
// databases live. No GraphDriver means no merged root (btrfs, zfs,
// containerd-only), and then the container contributes no packages.
type dockerInspect struct {
	GraphDriver struct {
		Data map[string]string `json:"Data"`
	} `json:"GraphDriver"`
}

// scanContainers adds the packages of the containers running on this host.
//
// It is deliberately the last thing the collector does and it never fails the
// host inventory: every way it can degrade (no socket, no permission, no
// daemon, no merged dir) becomes a problem or a note with a machine-readable
// reason, and the host records stay in the result.
//
// It publishes no container inventory (§6.18 took it): what stays here is
// `packages[].container`, the id that attributes a package record to a
// container. Two lists of containers with different membership is the
// two-truths bug the project exists to avoid.
func scanContainers(ctx *engine.Context, out *data, probs *[]problem, notes *[]string) {
	sockets := ctx.Config.Containers.Sockets
	if len(sockets) == 0 {
		return
	}

	if ctx.Offline {
		// --root audits a mounted tree: dialing its socket would reach the
		// operator's daemon, not the image's (SPECS.md §4). Say so only when
		// there was something to reach.
		for _, sock := range sockets {
			if ctx.Root.Exists(sock) {
				*notes = append(*notes,
					"container inspection skipped: offline mode (docker socket present in the audited tree)")
				return
			}
		}
		return
	}

	sock := reachableSocket(ctx, probs, notes)
	if sock == "" {
		return
	}

	// The socket path is rooted like everything else: on the live host
	// Root.Dir() is "/", so this is the configured absolute path.
	addr := filepath.Join(ctx.Root.Dir(), filepath.FromSlash(sock))
	client := dockerapi.Dial(addr, dockerapi.Options{
		Timeout:     dockerapi.TimeoutFor(ctx, 0),
		MaxResponse: ctx.Config.Containers.Budget.MaxResponseBytes,
	})
	defer client.Close()

	body, err := client.Get(ctx, "/containers/json?all=true")
	if err != nil {
		*probs = append(*probs, dockerProblem(sock, err))
		return
	}
	var list []dockerListEntry
	if err := json.Unmarshal(body, &list); err != nil {
		*probs = append(*probs, problem{
			code:    engine.CodeParseFailed,
			message: fmt.Sprintf("%s: cannot decode the container list: %s", sock, err),
		})
		return
	}
	// The daemon's order is its own business, so sort before anything else:
	// the problems and the notes must all come out the same way twice
	// (SPECS.md §1.6), and the budget below must keep the same subset rather
	// than whatever the daemon felt like returning first.
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	if len(list) > maxContainers {
		*probs = append(*probs, problem{
			code: engine.CodeBudget,
			message: fmt.Sprintf("%s: %d containers, only the first %d scanned for packages",
				sock, len(list), maxContainers),
		})
		list = list[:maxContainers]
	}

	for _, entry := range list {
		if ctx.Err() != nil {
			*notes = append(*notes, "container inspection stopped: collector deadline reached")
			break
		}
		scanContainer(ctx, client, entry, out, probs)
	}
}

// scanContainer inspects one container and, when it has a readable merged
// root, runs the same five managers inside it.
func scanContainer(ctx *engine.Context, client *dockerapi.Client, entry dockerListEntry,
	out *data, probs *[]problem) {
	// `packages[].container` is the join key to §6.18's `containers[].id`,
	// so it is the daemon's id byte for byte: a truncated prefix is a
	// different string, and a consumer that matches on one finds nothing —
	// or, when two ids share that prefix, the wrong container. The short
	// spelling stays in the human-readable problems only.
	id := entry.ID
	short := id
	if len(short) > 12 {
		short = short[:12]
	}

	body, err := client.Get(ctx, "/containers/"+url.PathEscape(entry.ID)+"/json")
	if err != nil {
		*probs = append(*probs, problem{
			code:    engine.CodeIncomplete,
			message: fmt.Sprintf("container %s: %s", short, errText(err)),
		})
		return
	}
	var info dockerInspect
	if err := json.Unmarshal(body, &info); err != nil {
		*probs = append(*probs, problem{
			code:    engine.CodeParseFailed,
			message: fmt.Sprintf("container %s: cannot decode the inspect response: %s", short, err),
		})
		return
	}

	merged := info.GraphDriver.Data["MergedDir"]
	if merged == "" {
		// Metadata only. §6.18 publishes the container with interior.outcome
		// naming this same cause; here, it means the container's packages are
		// missing from this inventory, which is incomplete package data.
		*probs = append(*probs, problem{
			code: engine.CodeIncomplete,
			message: fmt.Sprintf(
				"container %s: no readable merged dir; its packages were not inventoried", short),
		})
		return
	}

	for _, scan := range scans {
		res := scan(ctx, merged)
		for _, p := range res.probs {
			*probs = append(*probs, problem{
				code:    p.code,
				message: fmt.Sprintf("container %s: %s", short, p.message),
			})
		}
		for _, rec := range res.pkgs {
			rec.Container = id
			out.Packages = append(out.Packages, rec)
		}
	}
}

// reachableSocket returns the first configured socket that can be dialed, or ""
// when none can. A missing socket is the normal case on a host without a
// runtime and costs no status; a socket with no daemon behind it becomes a note;
// a denial is the coverage-matrix case (SPECS.md §7) and is reported as a
// problem.
func reachableSocket(ctx *engine.Context, probs *[]problem, notes *[]string) string {
	for _, sock := range ctx.Config.Containers.Sockets {
		addr := filepath.Join(ctx.Root.Dir(), filepath.FromSlash(sock))
		err := dockerapi.Probe(addr)
		if err == nil {
			return sock
		}
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case errors.Is(err, fs.ErrPermission):
			*probs = append(*probs, problem{
				code:    engine.CodePermission,
				message: fmt.Sprintf("docker socket %s: permission denied", sock),
			})
		default:
			// A socket file with no daemon behind it (stale after an upgrade).
			// Nothing to inventory, and nothing missing either.
			*notes = append(*notes, fmt.Sprintf("docker socket %s: %s", sock, errText(err)))
		}
	}
	return ""
}

// dockerProblem maps an API failure onto the closed code list: a refusal is a
// permission problem (the coverage matrix's "without socket access", SPECS.md
// §7), everything else is incomplete data.
func dockerProblem(sock string, err error) problem {
	if dockerapi.IsRefusal(err) {
		return problem{
			code:    engine.CodePermission,
			message: fmt.Sprintf("docker socket %s: daemon refused the request", sock),
		}
	}
	return problem{
		code:    engine.CodeIncomplete,
		message: fmt.Sprintf("docker socket %s: %s", sock, errText(err)),
	}
}
