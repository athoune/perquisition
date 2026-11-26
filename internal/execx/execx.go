// Package execx runs helper binaries on the audited host.
//
// Executing anything is a last resort (SPECS.md §1.1). When a collector does it,
// this package guarantees the rules the spec made non-negotiable:
//
//   - argv only: no shell is ever invoked, so nothing is re-parsed;
//   - an explicit PATH (config keywords.yaml) instead of inheriting the
//     audited host's PATH, which would let the audited system choose which
//     binary we run;
//   - a clean environment (LC_ALL=C, LANG=C, TZ=UTC) so parsing output is
//     deterministic;
//   - a deadline on every call;
//   - capped stdout/stderr, so a chatty binary cannot exhaust memory;
//   - offline mode refuses to execute anything at all: no foreign binary is
//     ever run against a mounted image (SPECS.md §4).
package execx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ErrNotFound is returned when a command is absent from every PATH entry.
var ErrNotFound = errors.New("executable not found")

// ErrOffline is returned in --root mode: the mounted image is data, not a
// system, and running its binaries would be both wrong and dangerous.
var ErrOffline = errors.New("offline mode: foreign binaries are never executed")

// DefaultTimeout applies when neither the runner nor the call sets one.
const DefaultTimeout = 15 * time.Second

// DefaultMaxOutput caps each captured stream.
const DefaultMaxOutput = 1 << 20 // 1 MiB

// Runner executes commands with a fixed policy.
type Runner struct {
	// Offline disables execution entirely.
	Offline bool
	// Path is the explicit PATH used to resolve names.
	Path []string
	// Timeout is the default per-call deadline.
	Timeout time.Duration
	// MaxOutput caps each captured stream.
	MaxOutput int
	// Log receives one line per command: start before the (possibly long)
	// call, done after it. Nil discards them. An exec is the only thing a
	// collector can block on for seconds, so it is where a silent run has
	// to speak.
	Log *slog.Logger
}

// Opts customises a single call.
type Opts struct {
	// AllowExit lists exit codes that mean "answering the question", not
	// failing. systemctl is-active returns 3 for inactive, is-enabled
	// returns 1 for disabled; treating those as errors loses the answer.
	AllowExit []int
	// Timeout overrides Runner.Timeout.
	Timeout time.Duration
	// MaxOutput overrides Runner.MaxOutput.
	MaxOutput int
	// Env appends environment entries. The clean base environment is always
	// applied first.
	Env []string
}

// Result is the outcome of one command.
type Result struct {
	Path      string        `json:"path"`
	Args      []string      `json:"args"`
	Stdout    []byte        `json:"-"`
	Stderr    []byte        `json:"-"`
	ExitCode  int           `json:"exit_code"`
	Duration  time.Duration `json:"duration"`
	Truncated bool          `json:"truncated"`
}

// ExitError reports a non-zero exit that was not in AllowExit.
type ExitError struct {
	Path   string
	Code   int
	Stderr string
}

func (e *ExitError) Error() string {
	msg := fmt.Sprintf("%s: exit status %d", e.Path, e.Code)
	if s := strings.TrimSpace(e.Stderr); s != "" {
		msg += ": " + firstLine(s, 200)
	}
	return msg
}

// NotFoundError reports a command absent from the explicit PATH.
type NotFoundError struct{ Name string }

func (e *NotFoundError) Error() string { return fmt.Sprintf("%s: %v", e.Name, ErrNotFound) }

// Is matches both ErrNotFound and fs.ErrNotExist, so collectors can check
// either spelling.
func (e *NotFoundError) Is(target error) bool {
	return target == ErrNotFound || target == fs.ErrNotExist
}

// Run executes name with default options.
func (r *Runner) Run(ctx context.Context, name string, args ...string) (*Result, error) {
	return r.RunOpts(ctx, name, args, Opts{})
}

// RunOpts executes name under the runner policy.
func (r *Runner) RunOpts(ctx context.Context, name string, args []string, opt Opts) (*Result, error) {
	if r.Offline {
		return nil, ErrOffline
	}
	if name == "" {
		return nil, errors.New("execx: empty command name")
	}

	timeout := opt.Timeout
	if timeout <= 0 {
		timeout = r.Timeout
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	maxOut := opt.MaxOutput
	if maxOut <= 0 {
		maxOut = r.MaxOutput
	}
	if maxOut <= 0 {
		maxOut = DefaultMaxOutput
	}

	bin, err := r.LookPath(name)
	if err != nil {
		return nil, err
	}

	log := r.logger()
	// Before the call, not after: this is the line that tells an operator
	// which command a long run is currently waiting on. The argv is capped —
	// `systemctl show` carries hundreds of unit names and would bury it.
	log.Debug("exec start", "bin", bin, "argv", joinArgv(args), "timeout", timeout)

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	stdout := &cappedBuffer{max: maxOut}
	stderr := &cappedBuffer{max: maxOut}

	cmd := newCommand(ctx, bin, args)
	cmd.Env = r.environ(opt.Env)
	// A killed process can leave children holding the stdout pipe open, which
	// makes Wait block forever and turns the 15 s deadline into an unbounded
	// one. WaitDelay closes the pipes 2 s after cancellation.
	cmd.WaitDelay = 2 * time.Second
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	start := time.Now()
	runErr := cmd.Run()
	res := &Result{
		Path:      bin,
		Args:      args,
		Stdout:    stdout.Bytes(),
		Stderr:    stderr.Bytes(),
		ExitCode:  0,
		Duration:  time.Since(start),
		Truncated: stdout.truncated || stderr.truncated,
	}
	// The exit code is resolved before the log line: logging right after
	// cmd.Run would report 0 for a command that just failed.
	var (
		exit   *execExitError
		isExit bool
	)
	if runErr != nil {
		exit, isExit = asExitError(runErr)
	}
	if isExit {
		res.ExitCode = exit.code
	}

	if deadline := ctx.Err(); deadline != nil {
		// A killed process has no exit code to report — the deadline is the
		// fact, and saying "exit 0" here would be a lie.
		log.Debug("exec done", "bin", bin, "duration_ms", res.Duration.Milliseconds(), "deadline", deadline)
	} else {
		log.Debug("exec done",
			"bin", bin,
			"exit", res.ExitCode,
			"duration_ms", res.Duration.Milliseconds(),
			"out_bytes", len(res.Stdout),
			"truncated", res.Truncated)
	}

	if runErr == nil {
		return res, nil
	}
	// A deadline is reported as a deadline, not as "signal: killed": the
	// collector must be able to tell a slow host from a failing command.
	if ctxErr := ctx.Err(); ctxErr != nil {
		return res, fmt.Errorf("execx: %s: %w", bin, ctxErr)
	}
	if isExit {
		if allows(opt.AllowExit, res.ExitCode) {
			return res, nil
		}
		return res, &ExitError{Path: bin, Code: res.ExitCode, Stderr: string(res.Stderr)}
	}
	return res, fmt.Errorf("execx: %s: %w", bin, runErr)
}

// LookPath resolves name against the runner's explicit PATH.
func (r *Runner) LookPath(name string) (string, error) {
	return LookPathIn(r.Path, name)
}

// LookPathIn resolves name against dirs. exec.LookPath is unusable here: it
// reads the process environment, which on an audited host is the audited
// host's PATH (SPECS.md §13, collector finding 5).
func LookPathIn(dirs []string, name string) (string, error) {
	if name == "" {
		return "", errors.New("execx: empty command name")
	}
	if strings.ContainsRune(name, '/') {
		return checkExecutable(name)
	}
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		if p, err := checkExecutable(filepath.Join(dir, name)); err == nil {
			return p, nil
		}
	}
	return "", &NotFoundError{Name: name}
}

func checkExecutable(p string) (string, error) {
	info, err := os.Stat(p)
	if err != nil {
		return "", err
	}
	if info.IsDir() || info.Mode()&0o111 == 0 {
		return "", fmt.Errorf("%s: %w", p, fs.ErrPermission)
	}
	return p, nil
}

func (r *Runner) environ(extra []string) []string {
	// Deliberately not os.Environ(): the audited host's environment is data
	// under audit, not configuration for the probe.
	env := []string{
		"PATH=" + strings.Join(r.Path, ":"),
		"LC_ALL=C",
		"LANG=C",
		"TZ=UTC",
	}
	return append(env, extra...)
}

func allows(list []int, code int) bool {
	for _, c := range list {
		if c == code {
			return true
		}
	}
	return false
}

// discard is the logger a Runner without one uses, so the nil case costs no
// allocation per command and no nil check at every call site.
var discard = slog.New(slog.NewTextHandler(io.Discard, nil))

func (r *Runner) logger() *slog.Logger {
	if r.Log == nil {
		return discard
	}
	return r.Log
}

// joinArgv renders a command line for a log line, capped: `systemctl show`
// carries hundreds of unit names, and a 4 KB argv would bury the line that is
// supposed to say what the probe is waiting for. The cap is a log cap only —
// the command itself is never touched.
func joinArgv(args []string) string {
	const max = 200
	runes := []rune(strings.Join(args, " "))
	if len(runes) <= max {
		return string(runes)
	}
	return string(runes[:max]) + "…"
}

func firstLine(s string, max int) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > max {
		s = s[:max] + "…"
	}
	return s
}

// cappedBuffer keeps the first max bytes and remembers that it dropped some.
type cappedBuffer struct {
	max       int
	buf       []byte
	truncated bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if room := b.max - len(b.buf); room > 0 {
		if len(p) <= room {
			b.buf = append(b.buf, p...)
		} else {
			b.buf = append(b.buf, p[:room]...)
			b.truncated = true
		}
	} else if n > 0 {
		b.truncated = true
	}
	// Always report a full write: a short write makes os/exec abort the child.
	return n, nil
}

func (b *cappedBuffer) Bytes() []byte { return b.buf }
