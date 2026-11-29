package provenance

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"

	"github.com/athoune/perquisition/internal/engine/enginetest"
)

const aptHistoryBody = `Start-Date: 2026-11-20  10:12:33
Commandline: apt install nginx
Install: nginx:amd64 (1.22.1-9, automatic), nginx-common:amd64 (1.22.1-9, automatic)
End-Date: 2026-11-20  10:12:40

Start-Date: 2026-11-21  08:00:00
Commandline: apt install ./local-tool.deb
Install: local-tool:amd64 (0.1)
End-Date: 2026-11-21  08:00:02

Start-Date: 2026-11-22  09:00:00
Commandline: apt remove nginx
Remove: nginx:amd64 (1.22.1-9)
End-Date: 2026-11-22  09:00:01
`

func TestParseAptHistoryKeepsTheCommandLine(t *testing.T) {
	installs := parseAptHistory(aptHistory, []byte(aptHistoryBody))
	if len(installs) != 2 {
		t.Fatalf("got %d installs; want 2 (a Remove: block is not an install)", len(installs))
	}
	if installs[0].Command == nil || *installs[0].Command != "apt install nginx" {
		t.Fatalf("command = %v", installs[0].Command)
	}
	if len(installs[0].Packages) != 2 {
		t.Fatalf("packages = %v; want two, split on the separator comma only", installs[0].Packages)
	}
	if installs[0].At == nil || *installs[0].At != "2026-11-20  10:12:33" {
		t.Fatalf("at = %v; want apt's own string", installs[0].At)
	}
	// The one that matters: a package installed from a file still has an
	// owner in dpkg, and only the command line says how it got there.
	if installs[1].Command == nil || *installs[1].Command != "apt install ./local-tool.deb" {
		t.Fatalf("command = %v", installs[1].Command)
	}
}

func TestSplitPackageListHandlesTheVersionTuple(t *testing.T) {
	got := splitPackageList("a:amd64 (1.0, automatic), b (2.0), c")
	want := []string{"a:amd64 (1.0, automatic)", "b (2.0)", "c"}
	if len(got) != len(want) {
		t.Fatalf("got %v; want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v; want %v", got, want)
		}
	}
}

func TestReadAptHistoryReadsRotatedGzip(t *testing.T) {
	dir := t.TempDir()

	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte(aptHistoryBody)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, filepath.FromSlash(aptHistory+".1.gz"))
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx := enginetest.Context(t, dir, enginetest.Options{})
	installs, problems := readAptHistory(ctx)
	if len(problems) != 0 {
		t.Fatalf("problems = %v", problems)
	}
	if len(installs) != 2 {
		t.Fatalf("got %d installs; want 2 from the rotated file", len(installs))
	}
}

func TestReadZypperHistoryRecordsTheRepo(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		zypperHistory: "2026-11-20 10:12:33|install|nginx|1.24.0-1.1|x86_64|repo-oss|abc\n" +
			"2026-11-20 10:13:00|remove|vim|9.0-1|x86_64|@System|\n",
	})
	ctx := enginetest.Context(t, dir, enginetest.Options{})

	installs, problems := readZypperHistory(ctx)
	if len(problems) != 0 {
		t.Fatalf("problems = %v", problems)
	}
	if len(installs) != 1 {
		t.Fatalf("got %d installs; want 1", len(installs))
	}
	if installs[0].Repo == nil || *installs[0].Repo != "repo-oss" {
		t.Fatalf("repo = %v; want repo-oss", installs[0].Repo)
	}
	if len(installs[0].Packages) != 1 || installs[0].Packages[0] != "nginx (1.24.0-1.1)" {
		t.Fatalf("packages = %v", installs[0].Packages)
	}
}

func TestDnfNoteWhenTheOriginFileExists(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/var/lib/dnf/history.sqlite": "sqlite",
	})
	ctx := enginetest.Context(t, dir, enginetest.Options{})
	note := dnfNote(ctx)
	if note == nil || *note == "" {
		t.Fatal("note = nil; want the unread origin record announced")
	}
}
