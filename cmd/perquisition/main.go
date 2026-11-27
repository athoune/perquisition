// Command perquisition audits a legacy Linux server over SSH.
//
// It prints exactly one JSON object on STDOUT and nothing else, ever
// (SPECS.md §3): the operator's shell is a `scp`-and-run pipeline, not a
// terminal. Diagnostics go to STDERR.
//
// Exit codes: 0 audit emitted (possibly partial), 1 fatal (no JSON),
// 2 usage error.
package main

import (
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/athoune/perquisition/internal/buildinfo"
	// Blank import: collectors register themselves from their own packages.
	_ "github.com/athoune/perquisition/internal/collect/all"
	"github.com/athoune/perquisition/internal/engine"
)

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	fs := flag.NewFlagSet(buildinfo.Name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var (
		showVersion    = fs.Bool("version", false, "print version and exit")
		listCollectors = fs.Bool("list-collectors", false, "list collectors and exit")
		only           = fs.String("only", "", "comma-separated collectors to run (default: all)")
		skip           = fs.String("skip", "", "comma-separated collectors to skip")
		packagesMode   = fs.String("packages", "on", "on|off: sugar for --skip packages")
		rawPkgDB       = fs.Bool("collect-raw-pkgdb", false, "embed raw text package databases as base64 (off by default)")
		rootDir        = fs.String("root", "", "audit a mounted image or container MergedDir instead of the live host")
		sample         = fs.Duration("sample", time.Minute,
			"measurement window for sampled collectors (0 disables; the default costs one minute per audit)")
		timeout = fs.Duration("timeout", 0, "overall watchdog for the whole audit (0 = none)")
		pretty  = fs.Bool("pretty", false, "indent the JSON output")
		verbose = fs.Bool("verbose", false,
			"log every command and step on STDERR (default: collector-level progress)")
	)

	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "%s audits a Linux host and prints one JSON object on STDOUT.\n\n", buildinfo.Name)
		fmt.Fprintf(os.Stderr, "Usage: %s [flags]\n\nFlags:\n", buildinfo.Name)
		fs.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nCollectors: %s\n", strings.Join(engine.Names(), " "))
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "%s: unexpected argument %q\n", buildinfo.Name, fs.Arg(0))
		return 2
	}

	if *showVersion {
		fmt.Printf("%s %s (commit %s, built %s, schema %s)\n",
			buildinfo.Name, engine.ProbeVersion(buildinfo.Version), buildinfo.Commit, buildinfo.BuiltAt, engine.SchemaVersion)
		return 0
	}
	if *listCollectors {
		list()
		return 0
	}

	skipList := splitList(*skip)
	switch strings.ToLower(*packagesMode) {
	case "on", "":
	case "off":
		skipList = append(skipList, "packages")
	default:
		fmt.Fprintf(os.Stderr, "%s: --packages must be on or off, got %q\n", buildinfo.Name, *packagesMode)
		return 2
	}
	if *sample < 0 {
		fmt.Fprintf(os.Stderr, "%s: --sample must be >= 0\n", buildinfo.Name)
		return 2
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: level(*verbose),
	}))

	env, err := engine.Run(engine.Options{
		Root:     *rootDir,
		Only:     splitList(*only),
		Skip:     skipList,
		Sample:   *sample,
		Overall:  *timeout,
		RawPkgDB: *rawPkgDB,
		Log:      logger,
	})
	if err != nil {
		var usage *engine.UsageError
		if errors.As(err, &usage) {
			fmt.Fprintf(os.Stderr, "%s: %s\n", buildinfo.Name, usage.Message)
			return 2
		}
		fmt.Fprintf(os.Stderr, "%s: fatal: %v\n", buildinfo.Name, err)
		return 1
	}

	out, err := engine.Marshal(env, *pretty)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: fatal: cannot encode the audit: %v\n", buildinfo.Name, err)
		return 1
	}
	if _, err := os.Stdout.Write(out); err != nil {
		// A broken pipe is the operator's business, not a reason to rewrite the
		// audit on STDERR and corrupt the pipeline.
		return 1
	}
	return 0
}

// level is the STDERR verbosity. Progress is on by default: an audit that says
// nothing for a minute is indistinguishable from a hung one (SPECS.md §1.3 —
// the operator must be able to see what the probe is waiting for). -verbose
// adds the per-command detail.
func level(verbose bool) slog.Level {
	if verbose {
		return slog.LevelDebug
	}
	return slog.LevelInfo
}

func splitList(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func list() {
	fmt.Printf("%-16s %-6s %-6s %-10s %s\n", "NAME", "READY", "ROOT", "OFFLINE", "SUMMARY")
	for _, c := range engine.Registered() {
		m := c.Meta()
		ready := "ready"
		if m.Stub {
			ready = "stub"
		}
		root := "-"
		if m.Privileged {
			root = "full"
		}
		offline := "runs"
		if m.RuntimeOnly {
			offline = "skipped"
		}
		fmt.Printf("%-16s %-6s %-6s %-10s %s\n", m.Name, ready, root, offline, m.Summary)
	}
}
