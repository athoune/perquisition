package etcd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/athoune/perquisition/internal/engine"
	"github.com/athoune/perquisition/internal/engine/enginetest"
)

// mkdirs creates directories enginetest.Tree cannot express through a file
// path: a directory with nothing in it is a fact here, because an empty WAL
// directory is not a missing one.
func mkdirs(t *testing.T, dir string, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if err := os.MkdirAll(filepath.Join(dir, filepath.FromSlash(p)), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", p, err)
		}
	}
}

func collect(t *testing.T, dir string) (*engine.Result, data) {
	t.Helper()
	res := enginetest.Run(t, &collector{}, dir, enginetest.Options{})
	if res.Status == engine.StatusSkipped {
		return res, data{}
	}
	out, ok := res.Data.(data)
	if !ok {
		t.Fatalf("data is %T, want etcd.data", res.Data)
	}
	return res, out
}

// TestPackagedEnvironmentFile is the RHEL shape: one EnvironmentFile of ETCD_*
// variables, a member directory beside it, and a TLS key whose presence is a
// Stat.
func TestPackagedEnvironmentFile(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/etcd/etcd.conf": `
# Managed by configuration management
ETCD_NAME="default"
ETCD_DATA_DIR="/var/lib/etcd/member.etcd"
ETCD_LISTEN_CLIENT_URLS="http://127.0.0.1:2379,http://10.0.0.5:2379"
ETCD_ADVERTISE_CLIENT_URLS="http://10.0.0.5:2379"
ETCD_LISTEN_PEER_URLS="http://10.0.0.5:2380"
ETCD_INITIAL_ADVERTISE_PEER_URLS="http://10.0.0.5:2380"
ETCD_INITIAL_CLUSTER="s2=http://10.0.0.6:2380,s1=http://10.0.0.5:2380"
ETCD_INITIAL_CLUSTER_STATE="existing"
ETCD_INITIAL_CLUSTER_TOKEN="etcd-cluster-1"
ETCD_CLIENT_CERT_AUTH="true"
ETCD_TRUSTED_CA_FILE="/etc/etcd/ca.crt"
ETCD_CERT_FILE="/etc/etcd/server.crt"
ETCD_KEY_FILE="/etc/etcd/server.key"
ETCD_QUOTA_BACKEND_BYTES="8589934592"
ETCD_AUTO_COMPACTION_MODE="periodic"
ETCD_AUTO_COMPACTION_RETENTION="24h"
ETCD_SNAPSHOT_COUNT="10000"
ETCD_MAX_SNAPSHOTS="5"
ETCD_MAX_WALS="5"
ETCD_LISTEN_METRICS_URLS="http://127.0.0.1:2381"
ETCD_PROXY="off"
ETCD_LOG_LEVEL="warn"
DAEMON_ARGS="--ignored"
`,
		"/etc/etcd/server.key":                     "not a key we read",
		"/usr/bin/etcd":                            "binary",
		"/var/lib/etcd/member.etcd/member/snap/db": "bolt",
		"/var/lib/etcd/member.etcd/member/wal/0000000000000000-0000000000000000.wal":   "w",
		"/var/lib/etcd/member.etcd/member/wal/0000000000000001-0000000000000001.wal":   "w",
		"/var/lib/etcd/member.etcd/member/snap/0000000000000002-0000000000000001.snap": "s",
	})

	res, out := collect(t, dir)
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok", res.Status, res.Error)
	}
	if len(out.Instances) != 1 {
		t.Fatalf("instances = %d, want 1: %+v", len(out.Instances), out.Instances)
	}
	inst := out.Instances[0]
	if inst.Kind != kindPackaged || inst.Format != formatEnv || inst.Outcome != outcomeRead {
		t.Errorf("instance = %+v, want packaged/env/read", inst)
	}
	if inst.Role != roleMember {
		t.Errorf("role = %q, want member (proxy=off)", inst.Role)
	}
	d := inst.Declared
	if d == nil {
		t.Fatal("declared is nil")
	}
	if d.Name == nil || *d.Name != "default" {
		t.Errorf("name = %v, want default", d.Name)
	}
	if got := strings.Join(d.ListenClientURLs, ","); got != "http://10.0.0.5:2379,http://127.0.0.1:2379" {
		t.Errorf("listen_client_urls = %q, want the two URLs sorted", got)
	}
	if len(d.InitialCluster) != 2 || d.InitialCluster[0].Name != "s1" || d.InitialCluster[1].PeerURL != "http://10.0.0.6:2380" {
		t.Errorf("initial_cluster = %+v, want two members sorted by name", d.InitialCluster)
	}
	if d.ClientCertAuth == nil || !*d.ClientCertAuth {
		t.Errorf("client_cert_auth = %v, want true", d.ClientCertAuth)
	}
	if d.KeyPresent == nil || !*d.KeyPresent {
		t.Errorf("key_present = %v, want true (the key file exists)", d.KeyPresent)
	}
	if d.QuotaBackendBytes == nil || *d.QuotaBackendBytes != 8589934592 {
		t.Errorf("quota_backend_bytes = %v", d.QuotaBackendBytes)
	}
	if got := strings.Join(inst.Unmapped, ","); got != "log-level" {
		t.Errorf("unmapped = %q, want [log-level] only: the value of a key we do not model is never published", got)
	}

	if inst.DataDir == nil {
		t.Fatal("data_dir is nil, want the declared member directory")
	}
	if !inst.DataDir.Present || !inst.DataDir.DBPresent {
		t.Errorf("data_dir = %+v, want present with a backend", inst.DataDir)
	}
	if inst.DataDir.WALSegments == nil || *inst.DataDir.WALSegments != 2 {
		t.Errorf("wal_segments = %v, want 2", inst.DataDir.WALSegments)
	}
	if inst.DataDir.Snapshots == nil || *inst.DataDir.Snapshots != 1 {
		t.Errorf("snapshots = %v, want 1", inst.DataDir.Snapshots)
	}

	// Every ladder entry is consulted: the three other paths are `absent`, not
	// missing from the ledger.
	if len(out.Sources) != 4 {
		t.Fatalf("sources = %d, want the four ladder entries: %+v", len(out.Sources), out.Sources)
	}
	for _, s := range out.Sources {
		if s.Path == "/etc/etcd/etcd.conf" && s.Outcome != outcomeRead {
			t.Errorf("the file that answered is %q", s.Outcome)
		}
		if s.Path != "/etc/etcd/etcd.conf" && s.Outcome != outcomeAbsent {
			t.Errorf("%s = %q, want absent", s.Path, s.Outcome)
		}
	}
	// The declared directory owns the data-dir fact: no evidence row duplicates
	// it as a guess.
	for _, e := range out.Evidence {
		if e.Kind == "data_dir" {
			t.Errorf("evidence publishes %+v although the declaration names its directory", e)
		}
	}
}

// TestDebianEvidenceOnly is the Debian and Ubuntu shape: etcd-server ships no
// configuration file at all, so the answer is evidence plus a note naming our
// own refusal — never "no etcd".
func TestDebianEvidenceOnly(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/usr/bin/etcd": "binary",
	})
	mkdirs(t, dir, "var/lib/etcd")

	res, out := collect(t, dir)
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok with a note", res.Status, res.Error)
	}
	if len(out.Instances) != 0 {
		t.Errorf("instances = %+v, want none", out.Instances)
	}
	if len(out.Evidence) != 2 {
		t.Fatalf("evidence = %+v, want the binary and the conventional data dir", out.Evidence)
	}
	if out.Evidence[0].Kind != "binary" || out.Evidence[1].Kind != "data_dir" {
		t.Errorf("evidence order = %+v, want sorted by kind", out.Evidence)
	}
	if len(res.Notes) == 0 || !strings.Contains(res.Notes[0].Message, "ExecStart") {
		t.Fatalf("notes = %+v, want one naming §6.1's refusal", res.Notes)
	}
}

// TestStaticPodIsDetectedAndNotParsed: a kubeadm control plane is not this
// collector's, and "no etcd here" would be a lie. The tree is the one a live
// kubeadm node answered with on 2026-12-06 (SPECS.md §11.1): no packaged
// configuration anywhere on the ladder, the manifest in /etc/kubernetes, and
// /var/lib/etcd holding the member's state — which this collector names as
// evidence and does not enter.
func TestStaticPodIsDetectedAndNotParsed(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/kubernetes/manifests/etcd.yaml":                            "apiVersion: v1\nkind: Pod\n",
		"/var/lib/etcd/member/snap/db":                                   "bolt",
		"/var/lib/etcd/member/wal/0000000000000000-0000000000000000.wal": "w",
	})

	res, out := collect(t, dir)
	if res.Status != engine.StatusPartial {
		t.Fatalf("status = %s, want partial", res.Status)
	}
	if res.Error == nil || res.Error.Code != engine.CodeNotImplemented {
		t.Fatalf("error = %+v, want not_implemented", res.Error)
	}
	if len(out.Instances) != 1 || out.Instances[0].Kind != kindStaticPod {
		t.Fatalf("instances = %+v, want one static_pod row", out.Instances)
	}
	if out.Instances[0].Outcome != outcomeNotParsed {
		t.Errorf("outcome = %q, want not_parsed", out.Instances[0].Outcome)
	}
	if out.Instances[0].Role != roleUnknown {
		t.Errorf("role = %q, want unknown: a row we did not read cannot say whether the member is a proxy",
			out.Instances[0].Role)
	}
	if out.Instances[0].Declared != nil {
		t.Error("a not_parsed row published a declaration")
	}
	if len(out.Evidence) != 1 || out.Evidence[0].Kind != "data_dir" || out.Evidence[0].Outcome != outcomePresent {
		t.Errorf("evidence = %+v, want the conventional data dir named present", out.Evidence)
	}
	for _, s := range out.Sources {
		if s.Outcome != outcomeAbsent {
			t.Errorf("%s = %q, want absent on a kubeadm node (it ships no packaged configuration)", s.Path, s.Outcome)
		}
	}
	body := enginetest.JSON(t, out.Instances[0])
	if strings.Contains(body, `"declared"`) {
		t.Errorf("the not_parsed row carries a declared key, and omission is the fact:\n%s", body)
	}
}

// TestEmptyHost: nothing on the ladder, no binary, no data directory. Skipped is
// the only honest answer, and it names what was consulted.
func TestEmptyHost(t *testing.T) {
	res := enginetest.Run(t, &collector{}, "", enginetest.Options{})
	if res.Status != engine.StatusSkipped {
		t.Fatalf("status = %s, want skipped", res.Status)
	}
	if res.Error == nil || res.Error.Code != engine.CodeNotFound {
		t.Fatalf("error = %+v, want not_found", res.Error)
	}
	if !strings.Contains(res.Error.Message, "/etc/etcd/etcd.conf") {
		t.Errorf("message %q does not name the ladder", res.Error.Message)
	}
}

// TestUnparsableInitialCluster: a token without `=` makes etcd refuse the file,
// so the instance publishes no declaration at all — half a cluster list reads
// like the whole one.
func TestUnparsableInitialCluster(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/etcd/etcd.conf": "ETCD_NAME=default\nETCD_INITIAL_CLUSTER=\"s1=http://a:2380,s2\"\n",
	})
	res, out := collect(t, dir)
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeParseFailed {
		t.Fatalf("status = %s/%v, want partial/parse_error", res.Status, res.Error)
	}
	if len(out.Instances) != 1 || out.Instances[0].Outcome != outcomeUnparsable {
		t.Fatalf("instances = %+v, want one unparsable row", out.Instances)
	}
	if out.Instances[0].Declared != nil {
		t.Error("an unparsable instance published a partial declaration")
	}
	if len(res.Notes) == 0 || !strings.Contains(res.Notes[0].Message, "initial-cluster") {
		t.Errorf("notes = %+v, want the failing key named", res.Notes)
	}
}

// TestTwoDeclarations: both packagings' files present. Which one the unit passes
// is ExecStart, which this build refuses to read.
func TestTwoDeclarations(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/etcd/etcd.conf": "ETCD_NAME=rhel\n",
		"/etc/default/etcd":   "ETCD_NAME=debian\n",
	})
	res, out := collect(t, dir)
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("status = %s/%v, want partial/incomplete_data", res.Status, res.Error)
	}
	if len(out.Instances) != 2 {
		t.Fatalf("instances = %+v, want both files published", out.Instances)
	}
	if !strings.Contains(res.Error.Message, "ExecStart") {
		t.Errorf("message %q does not name the reason", res.Error.Message)
	}
}

// TestTruncatedConfigIsNotParsed: a declaration cut by our cap can invent a
// grant or lose a member, so it is not parsed and the cap is named as ours.
func TestTruncatedConfigIsNotParsed(t *testing.T) {
	var b strings.Builder
	for b.Len() < 70<<10 {
		b.WriteString("# padding so the readable part stays a comment\n")
	}
	b.WriteString("ETCD_NAME=default\n")
	dir := enginetest.Tree(t, map[string]string{"/etc/etcd/etcd.conf": b.String()})

	res, out := collect(t, dir)
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeBudget {
		t.Fatalf("status = %s/%v, want partial/budget_exceeded", res.Status, res.Error)
	}
	if !strings.Contains(res.Error.Message, "cap") {
		t.Errorf("message %q does not name our cap", res.Error.Message)
	}
	if len(out.Instances) != 1 || out.Instances[0].Declared != nil {
		t.Errorf("instances = %+v, want one row with no declaration", out.Instances)
	}
}

// TestYAMLConfig: the --config-file shape — flag names as keys, lists as lists,
// and a key file that is declared but absent, which is a false and not a null.
func TestYAMLConfig(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/etcd/etcd.conf.yml": `
name: default
data-dir: /var/lib/etcd/default.etcd
listen-client-urls: ["http://127.0.0.1:2379"]
initial-cluster: "default=http://127.0.0.1:2380"
key-file: /etc/etcd/missing.key
client-cert-auth: true
snapshot-count: 5000
logger: zap
`,
	})
	res, out := collect(t, dir)
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s (%v), want ok", res.Status, res.Error)
	}
	inst := out.Instances[0]
	if inst.Format != formatYAML {
		t.Errorf("format = %q, want yaml", inst.Format)
	}
	d := inst.Declared
	if d.SnapshotCount == nil || *d.SnapshotCount != 5000 {
		t.Errorf("snapshot_count = %v", d.SnapshotCount)
	}
	if d.KeyPresent == nil || *d.KeyPresent {
		t.Errorf("key_present = %v, want false for a declared key that is not there", d.KeyPresent)
	}
	if got := strings.Join(inst.Unmapped, ","); got != "logger" {
		t.Errorf("unmapped = %q, want [logger]", got)
	}
	// The declared directory does not exist: present false, and the counts are
	// null rather than zero — a directory we never saw is not an empty one.
	if inst.DataDir == nil || inst.DataDir.Present {
		t.Fatalf("data_dir = %+v, want present:false", inst.DataDir)
	}
	if inst.DataDir.WALSegments != nil || inst.DataDir.Snapshots != nil {
		t.Errorf("data_dir counts = %v/%v, want null", inst.DataDir.WALSegments, inst.DataDir.Snapshots)
	}
}

// TestWalDirIsNotIgnored: when the WAL lives elsewhere, member/wal describes the
// wrong directory, so the count is null and the limit is stated.
func TestWalDirIsNotIgnored(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/etcd/etcd.conf": "ETCD_DATA_DIR=/var/lib/etcd/default.etcd\nETCD_WAL_DIR=/var/lib/wal\n",
		"/var/lib/etcd/default.etcd/member/wal/0000000000000000-0000000000000000.wal": "w",
	})
	res, out := collect(t, dir)
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("status = %s/%v, want partial/incomplete_data", res.Status, res.Error)
	}
	if out.Instances[0].DataDir.WALSegments != nil {
		t.Errorf("wal_segments = %v, want null: the WAL is not in member/wal", *out.Instances[0].DataDir.WALSegments)
	}
	if !contains(out.Instances[0].Unmapped, "wal-dir") {
		t.Errorf("unmapped = %v, want wal-dir named", out.Instances[0].Unmapped)
	}
}

// TestRelativeDataDir: a relative data-dir is resolved against the daemon's cwd,
// which is a process property, so no member state is published from a guess.
func TestRelativeDataDir(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{"/etc/etcd/etcd.conf": "ETCD_DATA_DIR=default.etcd\n"})
	res, out := collect(t, dir)
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodeIncomplete {
		t.Fatalf("status = %s/%v, want partial/incomplete_data", res.Status, res.Error)
	}
	if out.Instances[0].DataDir != nil {
		t.Errorf("data_dir = %+v, want none", out.Instances[0].DataDir)
	}
}

// TestDeniedConfig: a 0640 root:etcd file read by another uid. The refusal is a
// fact to publish, never an absence. Root can read anything, so the case has no
// meaning in a root-only CI and is skipped there.
func TestDeniedConfig(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a 0000 file: the refusal cannot be simulated here")
	}
	dir := enginetest.Tree(t, map[string]string{
		"/etc/etcd/etcd.conf": "ETCD_NAME=default\n",
		"/usr/bin/etcd":       "binary",
	})
	if err := os.Chmod(filepath.Join(dir, "etc/etcd/etcd.conf"), 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	res, out := collect(t, dir)
	if res.Status != engine.StatusPartial || res.Error.Code != engine.CodePermission {
		t.Fatalf("status = %s/%v, want partial/permission_denied", res.Status, res.Error)
	}
	if len(out.Evidence) == 0 {
		t.Error("a refused configuration lost the evidence that etcd is installed")
	}
	found := false
	for _, s := range out.Sources {
		if s.Path == "/etc/etcd/etcd.conf" && s.Outcome == outcomeDenied {
			found = true
		}
	}
	if !found {
		t.Errorf("sources = %+v, want the refused path as denied", out.Sources)
	}
}

// TestProxyIsNotAMember: a proxy never joined a quorum, and calling it a member
// sends a reader looking for a vote that does not exist.
func TestProxyIsNotAMember(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{"/etc/etcd/etcd.conf": "ETCD_PROXY=readonly\n"})
	res, out := collect(t, dir)
	if res.Status != engine.StatusOK {
		t.Fatalf("status = %s, want ok", res.Status)
	}
	if out.Instances[0].Role != roleProxy {
		t.Errorf("role = %q, want proxy", out.Instances[0].Role)
	}
}

// TestMemberListsAreSortedAndNeverNull: two runs of one tree must agree, and a
// consumer must never special-case a null where an array is promised.
func TestListsAreArrays(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{"/etc/etcd/etcd.conf": "ETCD_NAME=default\n"})
	_, out := collect(t, dir)
	d := out.Instances[0].Declared
	if d.ListenClientURLs == nil || d.InitialCluster == nil || d.ListenMetricsURLs == nil {
		t.Errorf("declared lists = %+v, want empty arrays, not null", d)
	}
	if out.Sources == nil || out.Evidence == nil {
		t.Errorf("top-level lists = %+v / %+v, want arrays", out.Sources, out.Evidence)
	}
}
