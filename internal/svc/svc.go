// Package svc answers, for one audited root, the two questions the probe ends
// up asking more than once: which init system governs that root, and what that
// root declares should run (SPECS.md §6.18).
//
// It exists because three collectors — openrc (§6.2), systemd (§6.1) and the
// future supervisors (§6.19) — and a container's interior all need the same
// answer, and a second implementation of "what does this root declare" drifts
// from the first, and the drifting one is the one nobody reviews (SPECS.md §12,
// "Extraction before the third caller"). The extraction therefore lands before
// the third caller exists, with openrc's and systemd's fixtures proving it
// changed nothing — the internal/pkgdb precedent, one directory over.
//
// Three properties every function here keeps:
//
//   - reads only, through the injected root: no os.ReadFile on an absolute
//     path, no exec, no write. A declaration is a file fact (SPECS.md §1.1), so
//     --root has to give the same answer a live host does.
//   - bounded: every ReadDir goes through MaxDirEntries and every read has an
//     explicit budget (SPECS.md §1.4), and a cut is reported as *our* cut, as
//     a Truncated flag, never as a property of the host (AGENTS.md rule 8).
//   - deterministic: directories are read in the order fsx.ReadDir sorts them,
//     and callers publish only sorted views (SPECS.md §1.6).
//
// What is deliberately absent: runtime state. "Is that service running" lives
// behind the init's socket and in /run, and the join between a declaration and
// a process is not the probe's to make (SPECS.md §3.1, §6.19).
package svc

// MaxDirEntries budgets every ReadDir the declaration scanners make: a
// runlevel or unit directory holds at most one entry per service, and the
// budget exists so a crafted tree cannot turn the scan into an unbounded one
// (SPECS.md §1.4). One number, shared by every scanner, so two collectors can
// never disagree about what "the entry budget" means in a note they publish.
const MaxDirEntries = 8192
