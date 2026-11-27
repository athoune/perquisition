package packages

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/athoune/perquisition/internal/engine"
)

// Container inventory bounds. The Docker API is local IPC (SPECS.md §1.2
// explicitly allows the unix socket), but it is still an unbounded source: a
// host with thousands of stopped containers and a daemon that answers slowly
// must not eat the collector's deadline.
const (
	maxContainers     = 1000
	maxDockerResponse = 8 << 20
	dockerDialTimeout = 3 * time.Second
	dockerTimeout     = 10 * time.Second
)

// dockerListEntry is the subset of GET /containers/json this collector reads.
type dockerListEntry struct {
	ID    string   `json:"Id"`
	Names []string `json:"Names"`
	Image string   `json:"Image"`
	State string   `json:"State"`
}

// dockerInspect is the subset of GET /containers/{id}/json: the name and the
// overlay MergedDir, which is where the container's package databases live.
// No GraphDriver means no merged root (btrfs, zfs, containerd-only), and then
// the container is metadata only (SPECS.md §6.10).
type dockerInspect struct {
	Name        string `json:"Name"`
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
func scanContainers(ctx *engine.Context, out *data, probs *[]problem, notes *[]string) {
	sockets := ctx.Config.Packages.DockerSockets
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
	client, closeIdle := dockerClient(addr, requestTimeout(ctx))
	defer closeIdle()

	body, err := dockerGet(ctx, client, "/containers/json?all=true")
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
	// the records, the problems and the notes must all come out the same way
	// twice (SPECS.md §1.6), and the budget below must keep the same subset
	// rather than whatever the daemon felt like returning first.
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	if len(list) > maxContainers {
		*probs = append(*probs, problem{
			code: engine.CodeBudget,
			message: fmt.Sprintf("%s: %d containers, only the first %d inventoried",
				sock, len(list), maxContainers),
		})
		list = list[:maxContainers]
	}
	// Probed and empty is a different answer from never probed: keep the key
	// so the local phase can tell them apart (omitempty then means "no
	// Docker here", not "no containers here").
	if out.Containers == nil {
		out.Containers = []container{}
	}

	for _, entry := range list {
		if ctx.Err() != nil {
			*notes = append(*notes, "container inspection stopped: collector deadline reached")
			break
		}
		out.Containers = append(out.Containers,
			scanContainer(ctx, client, entry, out, probs))
	}
}

// scanContainer inspects one container and, when it has a readable merged
// root, runs the same five managers inside it.
func scanContainer(ctx *engine.Context, client *http.Client, entry dockerListEntry,
	out *data, probs *[]problem) container {
	id := entry.ID
	if len(id) > 12 {
		id = id[:12]
	}
	c := container{
		ID:    id,
		Name:  firstName(entry.Names),
		Image: entry.Image,
		State: entry.State,
	}

	body, err := dockerGet(ctx, client, "/containers/"+url.PathEscape(entry.ID)+"/json")
	if err != nil {
		c.Reason = "inspect failed"
		*probs = append(*probs, problem{
			code:    engine.CodeIncomplete,
			message: fmt.Sprintf("container %s: %s", id, errText(err)),
		})
		return c
	}
	var info dockerInspect
	if err := json.Unmarshal(body, &info); err != nil {
		c.Reason = "inspect failed"
		*probs = append(*probs, problem{
			code:    engine.CodeParseFailed,
			message: fmt.Sprintf("container %s: cannot decode the inspect response: %s", id, err),
		})
		return c
	}
	if c.Name == "" {
		c.Name = strings.TrimPrefix(info.Name, "/")
	}

	merged := info.GraphDriver.Data["MergedDir"]
	if merged == "" {
		// Metadata only. The reason is on the container entry, and the audit
		// must see it: a container we could not inventory is missing data.
		c.Reason = "no readable merged dir"
		*probs = append(*probs, problem{
			code: engine.CodeIncomplete,
			message: fmt.Sprintf(
				"container %s: no readable merged dir; its packages were not inventoried", id),
		})
		return c
	}
	c.MergedDir = merged

	// The container's own distribution, before anything else in its root:
	// phase 2 namespaces this container's SBOM with it, and a missing answer
	// (distroless) is a null to report rather than a gap to fill with the
	// host's identity.
	c.Distro = readContainerDistro(ctx, merged)

	found := false
	for _, scan := range scans {
		res := scan(ctx, merged)
		found = found || res.src.Found
		for _, p := range res.probs {
			*probs = append(*probs, problem{
				code:    p.code,
				message: fmt.Sprintf("container %s: %s", id, p.message),
			})
		}
		for _, rec := range res.pkgs {
			rec.Container = id
			out.Packages = append(out.Packages, rec)
			c.Packages++
		}
	}

	if c.Packages == 0 && c.Reason == "" {
		// A distroless image has a merged root and no package database:
		// nothing to inventory, and nothing wrong either. When a database was
		// there and yielded nothing, the problems above already say why — this
		// only has to stop claiming there was no database.
		if found {
			c.Reason = "no packages read"
		} else {
			c.Reason = "no package database"
		}
	}
	return c
}

// reachableSocket returns the first configured Docker socket that can be
// dialed, or "" when none can. A missing socket is the normal case on a host
// without Docker and costs no status; a socket with no daemon behind it
// becomes a note; a denial is the coverage-matrix case (SPECS.md §7) and is
// reported as a problem.
func reachableSocket(ctx *engine.Context, probs *[]problem, notes *[]string) string {
	for _, sock := range ctx.Config.Packages.DockerSockets {
		addr := filepath.Join(ctx.Root.Dir(), filepath.FromSlash(sock))
		conn, err := net.DialTimeout("unix", addr, dockerDialTimeout)
		if err == nil {
			_ = conn.Close()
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

// dockerClient talks to one unix socket. The URL host never reaches the
// network: DialContext ignores it and opens the socket instead, so no DNS
// lookup and no TCP dial happens (SPECS.md §8 asserts this in a test).
func dockerClient(addr string, timeout time.Duration) (*http.Client, func()) {
	transport := &http.Transport{
		DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(dialCtx, "unix", addr)
		},
	}
	return &http.Client{Transport: transport, Timeout: timeout}, transport.CloseIdleConnections
}

// requestTimeout caps the HTTP budget at whatever is left of the collector's
// deadline, so a slow daemon cannot be the reason the whole result is late.
func requestTimeout(ctx *engine.Context) time.Duration {
	timeout := dockerTimeout
	if deadline, ok := ctx.Deadline(); ok {
		if left := time.Until(deadline); left > 0 && left < timeout {
			timeout = left
		}
	}
	return timeout
}

// dockerError is a response that is not 200, with the status kept so the
// problem keeps its own code instead of collapsing into "incomplete".
type dockerError struct {
	status int
}

func (e *dockerError) Error() string {
	return fmt.Sprintf("docker API answered %d", e.status)
}

func dockerGet(ctx context.Context, client *http.Client, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDockerResponse+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxDockerResponse {
		return nil, fmt.Errorf("response larger than %d bytes", maxDockerResponse)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &dockerError{status: resp.StatusCode}
	}
	return body, nil
}

// dockerProblem maps an API failure onto the closed code list: a refusal is a
// permission problem (the coverage matrix's "without socket access", SPECS.md
// §7), everything else is incomplete data.
func dockerProblem(sock string, err error) problem {
	var de *dockerError
	if errors.As(err, &de) &&
		(de.status == http.StatusUnauthorized || de.status == http.StatusForbidden) {
		return problem{
			code:    engine.CodePermission,
			message: fmt.Sprintf("docker socket %s: daemon refused the request (%d)", sock, de.status),
		}
	}
	return problem{
		code:    engine.CodeIncomplete,
		message: fmt.Sprintf("docker socket %s: %s", sock, errText(err)),
	}
}

// firstName is the container's primary name as Docker lists it ("/web" →
// "web"). An unnamed container keeps an empty name rather than an id, which
// the entry already carries.
func firstName(names []string) string {
	for _, n := range names {
		return strings.TrimPrefix(n, "/")
	}
	return ""
}
