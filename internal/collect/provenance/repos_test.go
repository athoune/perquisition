package provenance

import (
	"testing"

	"github.com/athoune/perquisition/internal/engine/enginetest"
)

func TestParseAptOneLine(t *testing.T) {
	body := []byte(`# a comment
deb http://deb.debian.org/debian bookworm main contrib non-free
deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/debian bookworm stable
deb [trusted=yes] http://local.example/lab ./
deb-src http://deb.debian.org/debian bookworm main
not a source line
`)
	repos := parseAptOneLine("/etc/apt/sources.list", body)
	if len(repos) != 3 {
		t.Fatalf("got %d repos; want 3 (deb-src and garbage are not sources)", len(repos))
	}
	if repos[0].URL == nil || *repos[0].URL != "http://deb.debian.org/debian" {
		t.Fatalf("url = %v", repos[0].URL)
	}
	if len(repos[0].Components) != 3 {
		t.Fatalf("components = %v; want three", repos[0].Components)
	}
	docker := repos[1]
	if len(docker.SignedBy) != 1 || docker.SignedBy[0] != "/etc/apt/keyrings/docker.gpg" {
		t.Fatalf("signed_by = %v", docker.SignedBy)
	}
	if docker.Suite == nil || *docker.Suite != "bookworm" {
		t.Fatalf("suite = %v", docker.Suite)
	}
	if repos[2].GPGCheck == nil || *repos[2].GPGCheck {
		t.Fatalf("gpg_check = %v; want false for trusted=yes", repos[2].GPGCheck)
	}
	if repos[0].Line != 2 {
		t.Fatalf("line = %d; want 2", repos[0].Line)
	}
}

func TestParseDeb822(t *testing.T) {
	body := []byte(`Types: deb
URIs: http://deb.debian.org/debian
Suites: bookworm bookworm-updates
Components: main contrib
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg

Types: deb-src
URIs: http://deb.debian.org/debian
Suites: bookworm
Components: main

Types: deb
URIs: https://repo.example/tools
Suites: stable
Enabled: no
`)
	repos := parseDeb822("/etc/apt/sources.list.d/x.sources", body)
	if len(repos) != 3 {
		t.Fatalf("got %d repos; want 3 (two suites of the first stanza, one disabled)", len(repos))
	}
	if *repos[0].URL != "http://deb.debian.org/debian" || *repos[1].Suite != "bookworm-updates" {
		t.Fatalf("repos = %+v", repos)
	}
	if repos[2].Enabled == nil || *repos[2].Enabled {
		t.Fatalf("enabled = %v; want false", repos[2].Enabled)
	}
}

func TestParseINIRepo(t *testing.T) {
	body := []byte(`[baseos]
name=Base
baseurl=https://mirror.example/baseos/$streamver/os/$basearch/
gpgcheck=1
enabled=1

[epel]
name=EPEL
metalink=https://mirrors.fedoraproject.org/metalink?repo=epel-9
gpgcheck=0
enabled=0
`)
	repos := parseINIRepo("dnf", "/etc/yum.repos.d/x.repo", body)
	if len(repos) != 2 {
		t.Fatalf("got %d repos; want 2", len(repos))
	}
	if repos[0].ID == nil || *repos[0].ID != "baseos" {
		t.Fatalf("id = %v; want baseos", deref(repos[0].ID))
	}
	if repos[1].ID == nil || *repos[1].ID != "epel" {
		t.Fatalf("id = %v; want epel", deref(repos[1].ID))
	}
	if repos[0].GPGCheck == nil || !*repos[0].GPGCheck {
		t.Fatalf("gpg_check = %v; want true", repos[0].GPGCheck)
	}
	if repos[1].Enabled == nil || *repos[1].Enabled {
		t.Fatalf("enabled = %v; want false", repos[1].Enabled)
	}
	if repos[1].URL == nil || *repos[1].URL != "https://mirrors.fedoraproject.org/metalink?repo=epel-9" {
		t.Fatalf("url = %v", repos[1].URL)
	}
}

func TestParseApkRepositories(t *testing.T) {
	body := []byte(`# main
https://dl-cdn.alpinelinux.org/alpine/v3.20/main
@testing https://dl-cdn.alpinelinux.org/alpine/edge/testing
#https://disabled.example/alpine/main
`)
	repos := parseApkRepositories("/etc/apk/repositories", body)
	if len(repos) != 2 {
		t.Fatalf("got %d repos; want 2", len(repos))
	}
	if *repos[1].URL != "https://dl-cdn.alpinelinux.org/alpine/edge/testing" {
		t.Fatalf("url = %v; want the URL without its @tag", repos[1].URL)
	}
}

func TestParsePacmanConfFollowsInclude(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/pacman.d/mirrorlist": "# comment\nServer = https://mirror.example/$repo/os/$arch\n",
	})
	ctx := enginetest.Context(t, dir, enginetest.Options{})

	body := []byte(`[options]
HoldPkg = pacman

[core]
Include = /etc/pacman.d/mirrorlist

[extra]
Server = https://extra.example/$repo/os/$arch
`)
	var problems []problem
	repos := parsePacmanConf(ctx, "/etc/pacman.conf", body, &problems)
	if len(problems) != 0 {
		t.Fatalf("problems = %v", problems)
	}
	if len(repos) != 2 {
		t.Fatalf("got %d repos; want 2 (the included mirror and extra)", len(repos))
	}
	if repos[0].File != "/etc/pacman.d/mirrorlist" {
		t.Fatalf("file = %s; want the included mirrorlist", repos[0].File)
	}
	if *repos[0].URL != "https://mirror.example/$repo/os/$arch" {
		t.Fatalf("url = %s; want the variables kept verbatim", *repos[0].URL)
	}
}

// TestReadReposJoinsTheManagers runs the reader over a tree with an apt source
// and a dnf source, which is a host with both — rare, but it is the only way
// to check the merge and the ordering in one pass.
func TestReadReposJoinsTheManagers(t *testing.T) {
	dir := enginetest.Tree(t, map[string]string{
		"/etc/apt/sources.list":                  "deb http://deb.debian.org/debian bookworm main\n",
		"/etc/yum.repos.d/epel.repo":             "[epel]\nbaseurl=https://epel.example/9\n",
		"/etc/apt/sources.list.d/pinned.sources": "Types: deb\nURIs: https://repo.example/tools\nSuites: stable\n",
		"/etc/apk/repositories":                  "https://dl-cdn.alpinelinux.org/alpine/v3.20/main\n",
	})
	ctx := enginetest.Context(t, dir, enginetest.Options{})

	repos, problems := readRepos(ctx)
	if len(problems) != 0 {
		t.Fatalf("problems = %v", problems)
	}
	if len(repos) != 4 {
		t.Fatalf("got %d repos; want 4", len(repos))
	}
	// Sorted by (manager, file, line): apk, apt, dnf.
	if repos[0].Manager != "apk" || repos[1].Manager != "apt" || repos[3].Manager != "dnf" {
		t.Fatalf("order = %s, %s, %s; want apk, apt, dnf", repos[0].Manager, repos[1].Manager, repos[3].Manager)
	}
}

// deref renders a nullable string for a failure message.
func deref(p *string) string {
	if p == nil {
		return "<null>"
	}
	return *p
}
