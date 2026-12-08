#!/bin/sh
# Generates the cloud-config that provisions the golden VM.
#
# Inputs (environment): OUT (directory to write into), ARCH (amd64), SSH_PUBKEY.
# Outputs: $OUT/user-data, $OUT/meta-data.
#
# Two things this file exists to get right, both measured on the first version
# of this VM (a hand-written cloud-config plus a few ssh commands):
#
#   - the distro's `golang-go` is 1.22 and `go.mod` asks for 1.25, so the guest
#     installs the `golang-1.25-go` package of the *minor the repository asks
#     for*. That package puts its binaries in /usr/lib/go-1.25/bin and creates
#     no /usr/bin/go (only the 1.22 `golang-go` meta does), hence the symlink.
#     A minor the release does not ship falls back to the upstream tarball
#     instead of failing the boot.
#   - `docker.io` in noble-updates is 29.1.3, the current line: the distro
#     package is fine for the daemon and there is no reason to add a repository.
#
# The instance-id is derived from user-data, so editing the seed (a new Go
# minor, another key) re-runs cloud-init on the *same* disk instead of leaving
# a guest provisioned by the previous version.
set -eu

: "${OUT:?}" "${ARCH:?}" "${SSH_PUBKEY:?}"
ROOT=$(cd "$(dirname "$0")/../.." && pwd)

GO_MINOR=$(sed -n 's/^go \([0-9]*\.[0-9]*\).*/\1/p' "$ROOT/go.mod" | head -1)
[ -n "$GO_MINOR" ] || { echo "seed.sh: no go directive in $ROOT/go.mod" >&2; exit 1; }
PUBKEY=$(cat "$SSH_PUBKEY")

mkdir -p "$OUT"
# The inner script is single-quoted twice: ${GO_MINOR} and ${ARCH} are expanded
# here, \${GO} is not (it is the guest's own variable).
cat > "$OUT/user-data" <<CLOUD
#cloud-config
users:
  - name: dev
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys:
      - ${PUBKEY}
package_update: true
packages:
  - docker.io
write_files:
  - path: /usr/local/sbin/golden-vm-setup
    permissions: "0755"
    content: |
      #!/bin/sh
      set -eu
      GO=${GO_MINOR}
      export DEBIAN_FRONTEND=noninteractive
      if apt-cache policy "golang-\${GO}-go" | grep -q 'Candidate: [0-9]'; then
        apt-get install -y "golang-\${GO}-go"
        ln -sf "/usr/lib/go-\${GO}/bin/go" /usr/local/bin/go
        ln -sf "/usr/lib/go-\${GO}/bin/gofmt" /usr/local/bin/gofmt
      else
        curl -fsSL -o /tmp/go.tgz "https://go.dev/dl/go\${GO}.0.linux-${ARCH}.tar.gz"
        tar -C /usr/local -xzf /tmp/go.tgz
        ln -sf /usr/local/go/bin/go /usr/local/bin/go
      fi
      usermod -aG docker dev
      systemctl enable --now docker
runcmd:
  - [ /usr/local/sbin/golden-vm-setup ]
CLOUD

if command -v shasum >/dev/null 2>&1; then
  HASH=$(shasum -a 256 "$OUT/user-data" | cut -c1-8)
else
  HASH=$(sha256sum "$OUT/user-data" | cut -c1-8)
fi
cat > "$OUT/meta-data" <<META
instance-id: golden-vm-${HASH}
local-hostname: golden-vm
META
