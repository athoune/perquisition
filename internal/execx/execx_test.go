package execx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func runner() *Runner {
	return &Runner{Path: []string{"/usr/local/bin", "/usr/bin", "/bin"}, Timeout: 5 * time.Second}
}

func requireBinary(t *testing.T, name string) string {
	t.Helper()
	path, err := LookPathIn([]string{"/usr/bin", "/bin"}, name)
	if err != nil {
		t.Skipf("%s is not available on this platform", name)
	}
	return path
}

func TestLookPathInUsesOnlyTheGivenDirs(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "probe-tool")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	got, err := LookPathIn([]string{dir}, "probe-tool")
	if err != nil {
		t.Fatalf("LookPathIn: %v", err)
	}
	if got != exe {
		t.Fatalf("got %q, want %q", got, exe)
	}
	if _, err := LookPathIn([]string{t.TempDir()}, "probe-tool"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestLookPathInIgnoresNonExecutableFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "not-exec"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LookPathIn([]string{dir}, "not-exec"); err == nil {
		t.Fatal("a non-executable file must not resolve")
	}
}

func TestRunCapturesStdout(t *testing.T) {
	echo := requireBinary(t, "echo")
	res, err := runner().Run(context.Background(), echo, "hello", "world")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if strings.TrimSpace(string(res.Stdout)) != "hello world" {
		t.Fatalf("stdout = %q", res.Stdout)
	}
	if res.ExitCode != 0 {
		t.Fatalf("exit code = %d", res.ExitCode)
	}
}

func TestRunDoesNotLeakTheParentEnvironment(t *testing.T) {
	env := requireBinary(t, "env")
	t.Setenv("PERQUISITION_TEST_SENTINEL", "leaked")

	res, err := runner().Run(context.Background(), env)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	out := string(res.Stdout)
	if strings.Contains(out, "PERQUISITION_TEST_SENTINEL") {
		t.Fatal("child inherited the parent environment")
	}
	for _, want := range []string{"LC_ALL=C", "LANG=C", "TZ=UTC"} {
		if !strings.Contains(out, want) {
			t.Fatalf("child environment is missing %q:\n%s", want, out)
		}
	}
}

func TestRunRejectsUnexpectedExitCode(t *testing.T) {
	falseBin := requireBinary(t, "false")
	_, err := runner().Run(context.Background(), falseBin)
	var exit *ExitError
	if !errors.As(err, &exit) || exit.Code != 1 {
		t.Fatalf("want ExitError with code 1, got %v", err)
	}
}

// systemctl is-active returns 3 for "inactive": a well-known answer, not a
// failure. The allowlist is how a collector says so (SPECS.md §13, finding 4).
func TestRunAllowsExpectedExitCodes(t *testing.T) {
	falseBin := requireBinary(t, "false")
	res, err := runner().RunOpts(context.Background(), falseBin, nil, Opts{AllowExit: []int{1}})
	if err != nil {
		t.Fatalf("allowed exit code still failed: %v", err)
	}
	if res.ExitCode != 1 {
		t.Fatalf("exit code = %d", res.ExitCode)
	}
}

func TestRunHonoursTheDeadline(t *testing.T) {
	sleep := requireBinary(t, "sleep")
	r := runner()
	_, err := r.RunOpts(context.Background(), sleep, []string{"2"}, Opts{Timeout: 50 * time.Millisecond})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want DeadlineExceeded, got %v", err)
	}
}

func TestOfflineRefusesToExecute(t *testing.T) {
	r := runner()
	r.Offline = true
	if _, err := r.Run(context.Background(), "/bin/echo", "x"); !errors.Is(err, ErrOffline) {
		t.Fatalf("want ErrOffline, got %v", err)
	}
}

func TestOutputIsCapped(t *testing.T) {
	echo := requireBinary(t, "echo")
	big := strings.Repeat("a", 5000)
	res, err := runner().RunOpts(context.Background(), echo, []string{big}, Opts{MaxOutput: 100})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Stdout) != 100 || !res.Truncated {
		t.Fatalf("len=%d truncated=%v, want 100/true", len(res.Stdout), res.Truncated)
	}
}
