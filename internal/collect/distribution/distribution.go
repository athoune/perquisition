// Package distribution identifies the Linux distribution and its version.
//
// This collector looks boring and is not: the local phase evaluates end-of-life
// from (id, version_id) at the *audit date* (SPECS.md §12), so a missing
// VERSION_ID silently reads as "not EOL". That is why the fields are pointers
// (absent is absent, never an empty string that looks like a value) and why the
// status is partial — never ok — when nothing could be identified.
package distribution

import (
	"strings"

	"github.com/athoune/perquisition/internal/engine"
)

type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta {
	return engine.Meta{
		Name:     "distribution",
		Summary:  "Distribution identity and version (os-release, lsb-release, release files)",
		Priority: 10,
	}
}

type data struct {
	// Source says which file answered: /etc/os-release, /etc/lsb-release, a
	// corroboration file, or "none".
	Source string `json:"source"`

	ID              *string  `json:"id"`
	IDLike          []string `json:"id_like"`
	Name            *string  `json:"name"`
	Version         *string  `json:"version"`
	VersionID       *string  `json:"version_id"`
	VersionCodename *string  `json:"version_codename"`
	PrettyName      *string  `json:"pretty_name"`
	VariantID       *string  `json:"variant_id"`

	// Corroboration is the verbatim first line of the release files that were
	// found. NOT a source of truth: evidence that the main source is plausible.
	Corroboration map[string]string `json:"corroboration,omitempty"`
	// Files lists every path the collector read, in the order it tried them.
	Files []string `json:"files"`
}

var osReleaseCandidates = []string{
	"/etc/os-release",     // usually a symlink to /usr/lib/os-release
	"/usr/lib/os-release", // the real file on merged-usr systems
}

var corroborationFiles = []string{
	"/etc/debian_version",
	"/etc/alpine-release",
	"/etc/redhat-release",
	"/etc/centos-release",
	"/etc/fedora-release",
	"/etc/SuSE-release",
	"/etc/arch-release",
}

func (c *collector) Collect(ctx *engine.Context) *engine.Result {
	out := data{
		IDLike: []string{},
		Files:  []string{},
	}

	for _, path := range osReleaseCandidates {
		raw, truncated, err := ctx.Root.ReadFileLimited(path, 64<<10)
		if err != nil {
			continue
		}
		out.Files = append(out.Files, path)
		if truncated {
			return engine.Partialf(engine.CodeParseFailed, out,
				"%s is larger than 64 KiB; refusing to parse a truncated file", path)
		}
		fields := parseOSRelease(string(raw))
		out.Source = path
		out.ID = field(fields, "ID")
		out.IDLike = splitIDLike(fields["ID_LIKE"])
		out.Name = field(fields, "NAME")
		out.Version = field(fields, "VERSION")
		out.VersionID = field(fields, "VERSION_ID")
		out.VersionCodename = field(fields, "VERSION_CODENAME")
		out.PrettyName = field(fields, "PRETTY_NAME")
		out.VariantID = field(fields, "VARIANT_ID")
		break
	}

	// lsb-release is the pre-freedesktop source; some minimal images only have it.
	if out.Source == "" {
		if raw, _, err := ctx.Root.ReadFileLimited("/etc/lsb-release", 16<<10); err == nil {
			out.Files = append(out.Files, "/etc/lsb-release")
			fields := parseOSRelease(string(raw))
			out.Source = "/etc/lsb-release"
			out.ID = field(fields, "DISTRIB_ID")
			out.VersionID = field(fields, "DISTRIB_RELEASE")
			out.VersionCodename = field(fields, "DISTRIB_CODENAME")
			out.PrettyName = field(fields, "DISTRIB_DESCRIPTION")
		}
	}

	out.Corroboration = corroborate(ctx, &out.Files)
	if len(out.Corroboration) == 0 {
		out.Corroboration = nil
	}

	switch out.Source {
	case "":
		res := engine.Partial(engine.CodeNotFound,
			"no os-release, lsb-release or release file found", out)
		return res.WithNote("this host cannot be matched against an end-of-life table")
	default:
		res := engine.OK(out)
		if out.ID == nil && out.Name == nil {
			res = engine.Partial(engine.CodeParseFailed,
				"release file found but carries neither ID nor NAME", out)
		}
		if out.VersionID == nil && out.ID != nil && !isRolling(*out.ID) {
			res = engine.Partial(engine.CodeIncomplete,
				"VERSION_ID is absent; end-of-life cannot be evaluated", out)
		}
		return res
	}
}

// corroborate reads the distro-specific version files. They are evidence, not
// the source: the normalized answer always comes from os-release when present.
func corroborate(ctx *engine.Context, files *[]string) map[string]string {
	var out map[string]string
	for _, path := range corroborationFiles {
		raw, truncated, err := ctx.Root.ReadFileLimited(path, 4096)
		if err != nil || truncated {
			continue
		}
		*files = append(*files, path)
		line := strings.TrimSpace(strings.SplitN(string(raw), "\n", 2)[0])
		if line == "" {
			continue
		}
		if out == nil {
			out = make(map[string]string, 2)
		}
		out[path] = line
	}
	return out
}

func field(fields map[string]string, key string) *string {
	v, ok := fields[key]
	if !ok || v == "" {
		return nil
	}
	return &v
}

func splitIDLike(s string) []string {
	if s == "" {
		return []string{}
	}
	parts := strings.Fields(s)
	if parts == nil {
		return []string{}
	}
	return parts
}

// isRolling names the distributions that legitimately have no VERSION_ID, so a
// missing version is not flagged as incomplete data for them.
func isRolling(id string) bool {
	switch strings.ToLower(id) {
	case "arch", "gentoo", "void", "nixos", "alpine-edge":
		return true
	}
	return false
}
