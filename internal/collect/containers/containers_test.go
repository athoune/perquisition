package containers

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/config"
	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
	"github.com/athoune/perquisition/internal/svc"
)

const (
	// A real id is 64 lowercase hex characters: the cgroup tier refuses
	// anything else, and a shorter fixture id would hide that.
	testID     = "7f4174e3f2fb0123456789abcdef0123456789abcdef0123456789abcdef0123"
	testMerged = "/var/lib/docker/overlay2/abc/merged"
	testSocket = "/var/run/docker.sock"
	testPid    = 2779351
)

// fixture materialises a tree in a short temporary directory: a unix socket
// path is capped at 104 bytes on macOS, and t.TempDir() appends the test name.
func fixture(t *testing.T, files map[string]string) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "pqc")
	if err != nil {
		t.Fatalf("temp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	for name, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", path, err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	return dir
}

// fakeAPI serves the four endpoints §6.18 reads, on a unix socket inside the
// fixture root: local IPC only, which is what SPECS.md §8 asserts.
func fakeAPI(t *testing.T, dir string, handler http.Handler) {
	t.Helper()
	sock := filepath.Join(dir, filepath.FromSlash(testSocket))
	if err := os.MkdirAll(filepath.Dir(sock), 0o755); err != nil {
		t.Fatalf("mkdir socket dir: %v", err)
	}
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen on %s: %v", sock, err)
	}
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(listener) }()
	t.Cleanup(func() { _ = srv.Close() })
}

// defaultChanges is the change list the fake daemon reports for one container:
// one of each kind the API defines, so a test sees the whole mapping.
func defaultChanges(w http.ResponseWriter, _ *http.Request) {
	_ = json.NewEncoder(w).Encode([]map[string]any{
		{"Path": "/var/lib/app", "Kind": 0},
		{"Path": "/var/lib/app/db.sqlite", "Kind": 1},
		{"Path": "/etc/localtime", "Kind": 2},
	})
}

// apiHandler answers the calls §6.18 reads with one container. inspect supplies
// the inspect payload, so each test can vary exactly the field it is about.
func apiHandler(inspect map[string]any) http.Handler {
	return apiHandlerWith(inspect, defaultChanges)
}

// apiHandlerWith is apiHandler with the /changes answer replaced, so a test can
// refuse that one call without inventing a second fake daemon.
func apiHandlerWith(inspect map[string]any, changes http.HandlerFunc) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/version", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Version":    "28.4.0",
			"Components": []map[string]any{{"Name": "Engine", "Version": "28.4.0"}},
		})
	})
	mux.HandleFunc("/info", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"SecurityOptions":    []string{"name=apparmor", "name=userns", "name=cgroupns"},
			"IPv4Forwarding":     true,
			"LiveRestoreEnabled": false,
			"LoggingDriver":      "json-file",
			"Warnings":           []string{"DEPRECATED: the api-cors-header parameter"},
		})
	})
	mux.HandleFunc("/containers/json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{{
			"Id": testID, "Names": []string{"/forgejo"}, "Image": "codeberg.org/x:16", "State": "running",
		}})
	})
	mux.HandleFunc("/containers/"+testID+"/json", func(w http.ResponseWriter, r *http.Request) {
		// The daemon only computes SizeRw for ?size=1, so the fake only sends
		// it then: a fake that always answered would hide the day this
		// collector stops asking, and null is what a consumer reads as
		// "not measured".
		payload := make(map[string]any, len(inspect))
		for k, v := range inspect {
			payload[k] = v
		}
		if r.URL.Query().Get("size") != "1" {
			delete(payload, "SizeRw")
		}
		_ = json.NewEncoder(w).Encode(payload)
	})
	mux.HandleFunc("/containers/"+testID+"/changes", changes)
	return mux
}

// running is the inspect payload of one fully described running container.
func running() map[string]any {
	return map[string]any{
		"Id":      testID,
		"Name":    "/forgejo",
		"Created": "2026-11-10T12:02:22Z",
		"State": map[string]any{
			"Status": "running", "Running": true, "Pid": testPid, "ExitCode": 0,
			"Health": map[string]any{"Status": "healthy"},
		},
		"Config": map[string]any{
			"Image": "codeberg.org/x:16",
			"User":  "",
			"Labels": map[string]string{
				"com.docker.compose.service":                    "server",
				"traefik.http.middlewares.auth.basicauth.users": "admin:$2y$10$SECRETHASH",
				"com.docker.compose.command":                    "--password hunter2",
			},
		},
		"HostConfig": map[string]any{
			"RestartPolicy": map[string]any{"Name": "unless-stopped", "MaximumRetryCount": 0},
			"Privileged":    false,
			"CapAdd":        []string{"NET_ADMIN"},
			"CapDrop":       []string{},
			"SecurityOpt":   []string{"no-new-privileges"},
			"Devices": []map[string]any{
				{"PathOnHost": "/dev/kmsg", "CgroupPermissions": "rw"},
			},
			"PidMode":     "host",
			"NetworkMode": "forgejo_default",
			"Binds":       []string{"/srv/data:/data:ro"},
			"Mounts": []map[string]any{
				{"Type": "volume", "Target": "/upload", "Source": "uploads", "ReadOnly": false,
					"VolumeOptions": map[string]any{
						"DriverConfig": map[string]any{"Options": map[string]string{"o": "bind", "device": "/", "type": "none"}},
					}},
			},
		},
		"Mounts": []map[string]any{
			{"Type": "volume", "Source": "uploads", "Destination": "/upload", "Driver": "local", "RW": true},
			{"Type": "bind", "Source": "/srv/data", "Destination": "/data", "RW": false, "Propagation": "rprivate"},
		},
		"GraphDriver":     map[string]any{"Data": map[string]string{"MergedDir": testMerged}},
		"RestartCount":    0,
		"AppArmorProfile": "docker-default",
		// SizeRw, which the daemon computes for this container: 1 MiB of
		// __pycache__ written into the image's own tree.
		"SizeRw": 1097728,
		"NetworkSettings": map[string]any{
			"Ports": map[string]any{
				"3000/tcp": []map[string]any{{"HostIp": "0.0.0.0", "HostPort": "3000"}},
			},
		},
	}
}

func run(t *testing.T, dir string, opts enginetest.Options) (*engine.Result, data) {
	t.Helper()
	res := enginetest.Run(t, &collector{}, dir, opts)
	return res, decode(t, res)
}

// withContainersBudget returns a Context whose containers block is this test's
// own copy. config.Load() is process-wide and cached, so editing the loaded
// block in place would leak into every test that runs after.
func withContainersBudget(t *testing.T, dir string, edit func(*config.Containers)) *engine.Context {
	t.Helper()
	ctx := enginetest.Context(t, dir, enginetest.Options{})
	cfg := *ctx.Config
	cfg.Containers = ctx.Config.Containers
	edit(&cfg.Containers)
	ctx.Config = &cfg
	return ctx
}

// decode reads the published payload back into its own type, which is what a
// consumer does: the JSON is the contract, not the Go struct.
func decode(t *testing.T, res *engine.Result) data {
	t.Helper()
	var out data
	raw, err := json.Marshal(res.Data)
	if err != nil {
		t.Fatalf("marshal data: %v", err)
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal data: %v", err)
	}
	return out
}

// Everything §6.18 promises about one container, asserted at once: lifecycle,
// posture, mounts merged from two API spellings, the cgroup join and the
// interior.
func TestFullContainer(t *testing.T) {
	dir := fixture(t, map[string]string{
		testMerged + "/etc/os-release":             "ID=alpine\nVERSION_ID=\"3.23.6\"\n",
		testMerged + "/etc/passwd":                 "root:x:0:0:root:/root:/bin/sh\n",
		testMerged + "/proc/1/comm":                "openrc-init\n",
		testMerged + "/etc/runlevels/default/sshd": "",
		"proc/" + itoa(testPid) + "/cgroup":        "0::/system.slice/docker-" + testID + ".scope\n",
	})
	fakeAPI(t, dir, apiHandler(running()))

	res, out := run(t, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	if len(out.Containers) != 1 {
		t.Fatalf("containers = %+v", out.Containers)
	}
	c := out.Containers[0]

	if c.ID != testID || c.Runtime != RuntimeDocker || c.Source != SourceDockerAPI {
		t.Errorf("identity = %s/%s/%s", c.ID, c.Runtime, c.Source)
	}
	if c.Writable.Bytes == nil || *c.Writable.Bytes != 1097728 {
		t.Errorf("writable.bytes = %v, want the layer's size", c.Writable.Bytes)
	}
	if c.Name == nil || *c.Name != "forgejo" {
		t.Errorf("name = %v", c.Name)
	}
	if c.Image == nil || *c.Image != "codeberg.org/x:16" {
		t.Errorf("image = %v", c.Image)
	}
	if c.State != StateRunning || c.Health != HealthHealthy {
		t.Errorf("state/health = %s/%s", c.State, c.Health)
	}
	if c.ExitCode != nil {
		t.Errorf("exit_code = %v, want null while running", *c.ExitCode)
	}
	if c.RestartPolicy == nil || *c.RestartPolicy != "unless-stopped" {
		t.Errorf("restart_policy = %v, want the runtime's own name", c.RestartPolicy)
	}
	if c.PID == nil || *c.PID != testPid {
		t.Fatalf("pid = %v", c.PID)
	}
	if c.Cgroup == nil || !strings.HasSuffix(*c.Cgroup, "docker-"+testID+".scope") {
		t.Errorf("cgroup = %v, want the kernel's own scope", c.Cgroup)
	}
	if len(c.Ports) != 1 || c.Ports[0].HostPort != 3000 || c.Ports[0].ContainerPort != 3000 || c.Ports[0].Proto != "tcp" {
		t.Errorf("ports = %+v", c.Ports)
	}

	// Mounts: two API spellings merged into one shape, and the volume keeps its
	// driver options — a local volume that is a host path is published as both.
	if len(c.Mounts) != 2 {
		t.Fatalf("mounts = %+v", c.Mounts)
	}
	if c.Mounts[0].Destination != "/data" || c.Mounts[0].RW {
		t.Errorf("bind = %+v, want /data read-write false (the -v :ro suffix)", c.Mounts[0])
	}
	if c.Mounts[1].Type != "volume" || !contains(c.Mounts[1].Options, "device=/") {
		t.Errorf("volume = %+v, want type volume with its driver options", c.Mounts[1])
	}

	if c.Namespaces.PID == nil || *c.Namespaces.PID != "host" {
		t.Errorf("namespaces.pid = %v, want host", c.Namespaces.PID)
	}
	if c.Namespaces.Userns != nil {
		t.Errorf("namespaces.userns = %v, want null: the container declares nothing", *c.Namespaces.Userns)
	}
	if len(c.Security.CapAdd) != 1 || c.Security.CapAdd[0] != "NET_ADMIN" {
		t.Errorf("cap_add = %v", c.Security.CapAdd)
	}
	if len(c.Security.Devices) != 1 || c.Security.Devices[0].Path != "/dev/kmsg" {
		t.Errorf("devices = %+v", c.Security.Devices)
	}
	if c.Security.AppArmorProfile == nil || *c.Security.AppArmorProfile != "docker-default" {
		t.Errorf("apparmor = %v", c.Security.AppArmorProfile)
	}

	// The label allowlist: one allowed key, one dropped with its value.
	if len(c.Labels) != 1 || c.Labels["com.docker.compose.service"] != "server" {
		t.Errorf("labels = %v, want only the allowlisted key", c.Labels)
	}

	// The interior: the container's own root, its own distro, its own init.
	if c.Interior.Source != interiorMergedDir || c.Interior.Outcome != "read" {
		t.Fatalf("interior = %s/%s", c.Interior.Source, c.Interior.Outcome)
	}
	if c.Interior.InitSystem == nil || *c.Interior.InitSystem != "openrc" {
		t.Errorf("init_system = %v, want openrc (from the container's own proc/1/comm)", c.Interior.InitSystem)
	}
	if len(c.Interior.Declared) != 1 || c.Interior.Declared[0].Name != "sshd" || c.Interior.Declared[0].Kind != "openrc" {
		t.Errorf("declared = %+v, want the OpenRC runlevel entry", c.Interior.Declared)
	}
	if c.Distro == nil || c.Distro.ID != "alpine" {
		t.Fatalf("distro = %+v, want the container's own alpine", c.Distro)
	}
	// Config.User "" is the OCI default and means uid 0 — an answer, not null.
	if c.User.Raw == nil || *c.User.Raw != "" {
		t.Errorf("user.raw = %v, want the empty string (the image declares none)", c.User.Raw)
	}
	if c.User.UID == nil || *c.User.UID != 0 || c.User.GID == nil || *c.User.GID != 0 {
		t.Errorf("user = %v/%v, want 0/0", c.User.UID, c.User.GID)
	}

	// The runtime half: version, count and the daemon verbatim.
	if len(out.Runtimes) != 1 {
		t.Fatalf("runtimes = %+v", out.Runtimes)
	}
	rt := out.Runtimes[0]
	if rt.Runtime != RuntimeDocker || !rt.Detected || !rt.Answered {
		t.Errorf("runtime = %+v", rt)
	}
	if rt.Version == nil || *rt.Version != "28.4.0" {
		t.Errorf("version = %v", rt.Version)
	}
	if rt.ContainersSeen != 1 {
		t.Errorf("containers_seen = %d", rt.ContainersSeen)
	}
	if rt.Daemon == nil || len(rt.Daemon.SecurityOptions) != 3 ||
		rt.Daemon.SecurityOptions[1] != "name=userns" {
		t.Fatalf("daemon = %+v, want the daemon's own order", rt.Daemon)
	}
	if rt.Daemon.Warnings == nil || len(rt.Daemon.Warnings) != 1 {
		t.Errorf("warnings = %v, want the daemon's own words", rt.Daemon.Warnings)
	}
}

// The whole marshalled envelope must not carry a label outside the allowlist:
// a field-by-field assertion would let the next field leak.
func TestLabelAllowlistHoldsForTheWholeEnvelope(t *testing.T) {
	dir := fixture(t, map[string]string{})
	fakeAPI(t, dir, apiHandler(running()))

	res, _ := run(t, dir, enginetest.Options{})
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"SECRETHASH", "hunter2"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("a non-allowlisted label value reached the envelope: %s", raw)
		}
	}
	if !strings.Contains(string(raw), "com.docker.compose.service") {
		t.Errorf("the allowlisted label is missing: %s", raw)
	}
}

// A user declared by name resolves against the container's own /etc/passwd, not
// the host's — and a numeric uid:gid pair is published as written.
func TestUserResolution(t *testing.T) {
	cases := []struct {
		user string
		uid  *int
		gid  *int
	}{
		{"root", intp(0), intp(0)},
		{"1000:1000", intp(1000), intp(1000)},
		{"app", intp(1001), intp(1002)},
	}
	for _, tc := range cases {
		inspect := running()
		inspect["Config"].(map[string]any)["User"] = tc.user
		dir := fixture(t, map[string]string{
			testMerged + "/etc/passwd": "root:x:0:0:root:/root:/bin/sh\napp:x:1001:1002::/app:/bin/sh\n",
		})
		fakeAPI(t, dir, apiHandler(inspect))

		res, out := run(t, dir, enginetest.Options{})
		if res.Status != engine.StatusOK {
			t.Fatalf("%s: status = %s (%v)", tc.user, res.Status, res.Error)
		}
		c := out.Containers[0]
		if !eqInt(c.User.UID, tc.uid) || !eqInt(c.User.GID, tc.gid) {
			t.Errorf("%s: uid/gid = %v/%v, want %v/%v", tc.user, c.User.UID, c.User.GID, tc.uid, tc.gid)
		}
	}
}

// A user nobody can resolve on an unreadable root is null, never 0: the
// interior's outcome names the cause.
func TestUnreadableRootLeavesTheUserNull(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads through permission bits; the case needs a normal user")
	}
	dir := fixture(t, map[string]string{
		testMerged + "/etc/passwd": "root:x:0:0:root:/root:/bin/sh\n",
	})
	inspect := running()
	inspect["Config"].(map[string]any)["User"] = "root"
	fakeAPI(t, dir, apiHandler(inspect))
	if err := os.Chmod(filepath.Join(dir, filepath.FromSlash(testMerged)), 0); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	res, out := run(t, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("got %s/%v, want partial/incomplete_data", res.Status, res.Error)
	}
	c := out.Containers[0]
	if c.User.UID != nil || c.User.GID != nil {
		t.Errorf("uid/gid = %v/%v, want null: the root could not answer", c.User.UID, c.User.GID)
	}
	if c.Interior.Outcome != "denied" {
		t.Errorf("interior.outcome = %s, want denied", c.Interior.Outcome)
	}
}

// The socket exists and refuses: the coverage matrix's non-root case, named.
func TestSocketRefusalIsPermissionDenied(t *testing.T) {
	dir := fixture(t, map[string]string{})
	fakeAPI(t, dir, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))

	res, out := run(t, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodePermission {
		t.Fatalf("got %s/%v, want partial/permission_denied", res.Status, res.Error)
	}
	if len(out.Containers) != 0 {
		t.Errorf("containers = %+v, want none published", out.Containers)
	}
	if len(out.Runtimes) != 1 || out.Runtimes[0].Answered {
		t.Fatalf("runtimes = %+v, want one row that did not answer", out.Runtimes)
	}
	if !strings.Contains(res.Error.Message, "refused") {
		t.Errorf("message = %q, want the refusal named", res.Error.Message)
	}
}

// A containerd socket with no docker must not read as "no containers": no API
// answered and nothing was seen, so empty and invisible are the same output.
func TestContainerdOnlyHostIsNotSilentlyEmpty(t *testing.T) {
	dir := fixture(t, map[string]string{
		// A socket file: Stat succeeds, and this version does not dial it.
		"/run/containerd/containerd.sock": "",
	})

	res, out := run(t, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("got %s/%v, want partial/incomplete_data", res.Status, res.Error)
	}
	if !strings.Contains(res.Error.Message, "containerd") {
		t.Errorf("message = %q, want the runtime named", res.Error.Message)
	}
	if out.Sources == nil || !hasSource(out.Sources, "run/containerd/containerd.sock", "not_attempted") {
		t.Errorf("sources = %+v, want the socket named as not_attempted", out.Sources)
	}
	if len(out.Containers) != 0 {
		t.Errorf("containers = %+v", out.Containers)
	}
}

// GET /info refusing leaves the inventory intact and the daemon unknown: an
// unanswered userns question must not read as a configured one.
func TestInfoRefusalDegradesTheDaemonOnly(t *testing.T) {
	dir := fixture(t, map[string]string{})
	mux := http.NewServeMux()
	mux.HandleFunc("/version", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"Version": "28.4.0"})
	})
	mux.HandleFunc("/info", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	})
	mux.HandleFunc("/containers/json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{})
	})
	fakeAPI(t, dir, mux)

	res, out := run(t, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("got %s/%v, want partial/incomplete_data", res.Status, res.Error)
	}
	if len(out.Runtimes) != 1 || out.Runtimes[0].Daemon != nil {
		t.Fatalf("runtimes = %+v, want a row with daemon null", out.Runtimes)
	}
	if out.Runtimes[0].Version == nil {
		t.Errorf("the inventory half must survive an /info failure")
	}
}

// A container the kernel names and no daemon describes: published anonymously,
// with the gap named, never guessed into a name.
func TestAnonymousCgroupContainer(t *testing.T) {
	dir := fixture(t, map[string]string{
		"proc/" + itoa(4242) + "/cgroup": "0::/kubepods.slice/cri-containerd-" + testID + ".scope\n",
	})

	res, out := run(t, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("got %s/%v, want partial/incomplete_data", res.Status, res.Error)
	}
	if len(out.Containers) != 1 {
		t.Fatalf("containers = %+v", out.Containers)
	}
	c := out.Containers[0]
	if c.ID != testID || c.Source != SourceCgroup || c.Runtime != RuntimeContainerd {
		t.Errorf("row = %+v", c)
	}
	if c.Name != nil || c.Image != nil || c.State != StateUnknown {
		t.Errorf("row names what the kernel cannot tell: %+v", c)
	}
	if c.PID == nil || *c.PID != 4242 {
		t.Errorf("pid = %v, want the scope's first process", c.PID)
	}
	if !strings.Contains(res.Error.Message, "containerd") {
		t.Errorf("message = %q, want the runtime named", res.Error.Message)
	}
	// A cgroup carries no write layer and there is no API to ask: `absent`,
	// not an empty layer, and never a zero.
	if c.Writable.Outcome != svc.OutcomeAbsent || c.Writable.Bytes != nil {
		t.Errorf("writable = %+v, want absent with a null byte count", c.Writable)
	}
	if c.Writable.Paths == nil {
		t.Errorf("writable.paths is null: an array a consumer has to special-case")
	}
}

// --writable: the leak metric. A mount is not part of the write layer, so the
// bytes the daemon counts are exactly the writes no volume took, and the change
// list names them. SizeRw only exists with ?size=1 — the fake drops it
// otherwise, so a collector that stops asking publishes null here.
func TestWritablePublishesSizeAndPaths(t *testing.T) {
	dir := fixture(t, map[string]string{})
	fakeAPI(t, dir, apiHandler(running()))

	res, out := run(t, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	c := out.Containers[0]
	w := c.Writable
	if w.Bytes == nil || *w.Bytes != 1097728 {
		t.Errorf("bytes = %v, want SizeRw 1097728 measured with ?size=1", w.Bytes)
	}
	if w.Outcome != svc.OutcomeRead {
		t.Errorf("outcome = %q, want read", w.Outcome)
	}
	if w.Truncated {
		t.Errorf("truncated = true under a 256-path budget")
	}
	want := []change{
		{Path: "/etc/localtime", Kind: ChangeDeleted},
		{Path: "/var/lib/app", Kind: ChangeModified},
		{Path: "/var/lib/app/db.sqlite", Kind: ChangeAdded},
	}
	if len(w.Paths) != len(want) {
		t.Fatalf("paths = %+v, want %+v", w.Paths, want)
	}
	for i := range want {
		if w.Paths[i] != want[i] {
			t.Errorf("paths[%d] = %+v, want %+v (sorted by path, kinds spelled)",
				i, w.Paths[i], want[i])
		}
	}
}

// A layer with a package cache in it must not publish a hundred thousand paths,
// and the cut is ours: the count stays the daemon's, the list is a lower bound.
func TestWritablePathListIsCapped(t *testing.T) {
	dir := fixture(t, map[string]string{})
	fakeAPI(t, dir, apiHandler(running()))

	ctx := withContainersBudget(t, dir, func(c *config.Containers) {
		c.Budget.MaxWritablePaths = 2
	})
	res := (&collector{}).Collect(ctx)
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeBudget {
		t.Fatalf("got %s/%v, want partial/budget_exceeded", res.Status, res.Error)
	}
	out := decode(t, res)
	w := out.Containers[0].Writable
	if len(w.Paths) != 2 || !w.Truncated {
		t.Errorf("paths = %+v truncated=%v, want 2 paths and truncated", w.Paths, w.Truncated)
	}
	if w.Bytes == nil || *w.Bytes != 1097728 {
		t.Errorf("bytes = %v: our path cap cannot change a count the daemon made", w.Bytes)
	}
	if !strings.Contains(res.Error.Message, "write layer") {
		t.Errorf("message = %q, want the cut named", res.Error.Message)
	}
}

// Half an answer is still an answer, and the half that was measured survives.
func TestWritableKeepsTheSizeWhenChangesAreRefused(t *testing.T) {
	dir := fixture(t, map[string]string{})
	fakeAPI(t, dir, apiHandlerWith(running(), func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"message":"changes not implemented by this driver"}`))
	}))

	res, out := run(t, dir, enginetest.Options{})
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("got %s/%v, want partial/incomplete_data", res.Status, res.Error)
	}
	w := out.Containers[0].Writable
	if w.Bytes == nil || *w.Bytes != 1097728 {
		t.Errorf("bytes = %v, want the size kept: one call failing does not retract the other", w.Bytes)
	}
	if w.Outcome != svc.OutcomeFailed || len(w.Paths) != 0 {
		t.Errorf("outcome = %q paths = %+v, want failed and no paths", w.Outcome, w.Paths)
	}
	if !strings.Contains(res.Error.Message, "changes") {
		t.Errorf("message = %q, want the failed call named", res.Error.Message)
	}
}

// An inspect that answers without the size is not an empty layer: a consumer
// that read `0` there would rank the leakiest container last.
func TestWritableWithoutTheSizeIsAGap(t *testing.T) {
	dir := fixture(t, map[string]string{})
	ctx := enginetest.Context(t, dir, enginetest.Options{})
	s := &scan{ctx: ctx, cfg: ctx.Config.Containers}

	w := s.writable(true, apiInspect{}, nil, testID, "7f4174e3f2fb")
	if w.Bytes != nil {
		t.Errorf("bytes = %v, want null and not an invented count", *w.Bytes)
	}
	if w.Outcome != svc.OutcomeFailed {
		t.Errorf("outcome = %q, want failed", w.Outcome)
	}
	if w.Paths == nil || len(w.Paths) != 0 {
		t.Errorf("paths = %v, want an empty array", w.Paths)
	}
	if len(s.probs) != 1 || s.probs[0].code != engine.CodeIncomplete {
		t.Errorf("problems = %+v, want one incomplete_data naming the gap", s.probs)
	}
}

// The measurement costs the daemon a walk per container, so it is budgeted, and
// the cut is named once as ours — the rest of the inventory is untouched.
func TestWritableBudgetIsCutAndNamed(t *testing.T) {
	dir := fixture(t, map[string]string{})
	ctx := enginetest.Context(t, dir, enginetest.Options{})
	ctx.Config.Containers.Budget.MaxWritableScans = 1
	s := &scan{ctx: ctx, cfg: ctx.Config.Containers}

	if !s.writableScan() {
		t.Fatal("the first container is measured")
	}
	if s.writableScan() {
		t.Fatal("the second is past a budget of one")
	}
	if len(s.notes) != 1 || !strings.Contains(s.notes[0], "write-layer budget is 1") {
		t.Errorf("notes = %q, want one note naming the cut as ours", s.notes)
	}
	if s.writableScan(); len(s.notes) != 1 {
		t.Errorf("notes = %q, want the cut named once, not per container", s.notes)
	}
}

// --root: an image carries no running container, and saying so is the answer.
func TestOfflineAnswersWithAnEmptyInventory(t *testing.T) {
	dir := fixture(t, map[string]string{"/etc/os-release": "ID=alpine\n"})

	res, out := run(t, dir, enginetest.Options{Offline: true})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	if out.Containers == nil || len(out.Containers) != 0 {
		t.Errorf("containers = %+v, want an empty array", out.Containers)
	}
	if out.Runtimes == nil || len(out.Runtimes) != 0 {
		t.Errorf("runtimes = %+v, want an empty array", out.Runtimes)
	}
	if len(res.Notes) == 0 || !strings.Contains(res.Notes[0].Message, "--root") {
		t.Errorf("notes = %+v, want the --root explanation", res.Notes)
	}
}

// A host with no runtime at all is `ok` with an empty inventory, and sources[]
// names every path that was consulted and came back absent.
func TestNoRuntimeIsAnEmptyAnswer(t *testing.T) {
	dir := fixture(t, map[string]string{})

	res, out := run(t, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	if len(out.Containers) != 0 || len(out.Runtimes) != 0 {
		t.Errorf("containers/runtimes = %+v/%+v", out.Containers, out.Runtimes)
	}
	if !hasSource(out.Sources, "var/run/docker.sock", "absent") {
		t.Errorf("sources = %+v, want the configured socket named as absent", out.Sources)
	}
}

// The container's distro is its own even when /etc/os-release is the usual
// absolute symlink: fsx re-anchors that link at the container's root, which is
// the whole reason the interior is a second Root and not a path prefix.
func TestDistroIsReadInsideTheContainerRoot(t *testing.T) {
	dir := fixture(t, map[string]string{
		"/usr/lib/os-release":              "ID=ubuntu\nVERSION_ID=\"24.04\"\n",
		testMerged + "/usr/lib/os-release": "ID=alpine\nVERSION_ID=\"3.21\"\n",
	})
	enginetest.Symlink(t, dir, "/usr/lib/os-release", testMerged+"/etc/os-release")
	fakeAPI(t, dir, apiHandler(running()))

	res, out := run(t, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	d := out.Containers[0].Distro
	if d == nil || d.ID != "alpine" {
		t.Fatalf("distro = %+v, want the container's alpine, never the host's ubuntu", d)
	}
	if d.VersionID == nil || *d.VersionID != "3.21" {
		t.Errorf("version_id = %v", d.VersionID)
	}
}

// A numeric user:gid needs no root to resolve: it is written in the
// declaration. Only a *name* needs the container's /etc/passwd.
func TestNumericUserResolvesWithoutARoot(t *testing.T) {
	inspect := running()
	inspect["Config"].(map[string]any)["User"] = "1000:1000"
	inspect["State"] = map[string]any{"Status": "exited", "Running": false, "Pid": 0, "ExitCode": 0}
	inspect["GraphDriver"] = map[string]any{"Data": map[string]string{}}
	dir := fixture(t, map[string]string{})
	fakeAPI(t, dir, apiHandler(inspect))

	_, out := run(t, dir, enginetest.Options{})
	c := out.Containers[0]
	if c.User.UID == nil || *c.User.UID != 1000 || c.User.GID == nil || *c.User.GID != 1000 {
		t.Fatalf("user = %v/%v, want 1000/1000", c.User.UID, c.User.GID)
	}
	if c.Interior.Outcome != "absent" {
		t.Errorf("interior.outcome = %s, want absent", c.Interior.Outcome)
	}
}

// A stopped container has no pid and no root: null and `absent`, not a gap.
func TestStoppedContainerHasNoPidAndNoInterior(t *testing.T) {
	inspect := running()
	inspect["State"] = map[string]any{"Status": "exited", "Running": false, "Pid": 0, "ExitCode": 3}
	inspect["GraphDriver"] = map[string]any{"Data": map[string]string{}}
	dir := fixture(t, map[string]string{})
	fakeAPI(t, dir, apiHandler(inspect))

	res, out := run(t, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v): a stopped container is a complete answer", res.Status, res.Error)
	}
	c := out.Containers[0]
	if c.PID != nil || c.Cgroup != nil {
		t.Errorf("pid/cgroup = %v/%v, want null", c.PID, c.Cgroup)
	}
	if c.ExitCode == nil || *c.ExitCode != 3 {
		t.Errorf("exit_code = %v, want 3", c.ExitCode)
	}
	if c.Interior.Source != interiorNone || c.Interior.Outcome != "absent" {
		t.Errorf("interior = %s/%s, want none/absent", c.Interior.Source, c.Interior.Outcome)
	}
}

func hasSource(sources []svc.Source, path string, outcome string) bool {
	for _, s := range sources {
		if s.Path == path && string(s.Outcome) == outcome {
			return true
		}
	}
	return false
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func eqInt(a, b *int) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func intp(v int) *int { return &v }

func itoa(v int) string { return strconv.Itoa(v) }

// /var/run is a symlink to /run on every systemd host, and the configured
// socket ladder lists both paths. They are one socket, so they must be one
// dial: a real host published 12 container rows for 6 containers — everything
// twice, under two identical runtime rows — before this was fixed.
func TestOneSocketSpelledTwiceIsDialedOnce(t *testing.T) {
	dir := fixture(t, map[string]string{})
	if err := os.MkdirAll(filepath.Join(dir, "run"), 0o755); err != nil {
		t.Fatalf("mkdir run: %v", err)
	}
	enginetest.Symlink(t, dir, "../run", "var/run")
	fakeAPI(t, dir, apiHandler(running()))

	res, out := run(t, dir, enginetest.Options{})
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v)", res.Status, res.Error)
	}
	if len(out.Runtimes) != 1 {
		t.Fatalf("runtimes = %+v, want one: /var/run and /run are the same socket",
			out.Runtimes)
	}
	if len(out.Containers) != 1 {
		t.Fatalf("containers = %d, want 1: the inventory was dialed once",
			len(out.Containers))
	}
	// The second spelling is still named, as an answer rather than as silence:
	// the first one answered, the second one is the same socket once resolved.
	var first, second *svc.Source
	for i := range out.Sources {
		switch out.Sources[i].Path {
		case "var/run/docker.sock":
			first = &out.Sources[i]
		case "run/docker.sock":
			second = &out.Sources[i]
		}
	}
	if first == nil || second == nil {
		t.Fatalf("sources = %+v, want both spellings named", out.Sources)
	}
	if second.Detail == nil || !strings.Contains(*second.Detail, "same socket") {
		t.Errorf("run/docker.sock detail = %v, want it named as the same socket", second.Detail)
	}
	if first.Detail != nil {
		t.Errorf("var/run/docker.sock detail = %q, want the dialed entry to carry none", *first.Detail)
	}
}
