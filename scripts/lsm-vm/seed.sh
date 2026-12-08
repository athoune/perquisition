#!/bin/sh
# cloud-config for the SELinux guest.
#
# Deliberately empty of packages: the probe is a static binary the Makefile
# copies in, and nothing else is needed to read a kernel. That is what keeps
# this guest to one 468 MB cloud image and a few seconds of provisioning —
# `boot-not-booted` and `boot-disabled` need reboots, not tooling.
#
# The instance-id is derived from user-data, so editing the seed (another key)
# re-provisions the same disk instead of leaving a guest provisioned by the
# previous version. Same trick as ../golden-vm/seed.sh.
set -eu

: "${OUT:?}" "${ARCH:?}" "${SSH_PUBKEY:?}"
PUBKEY=$(cat "$SSH_PUBKEY")

mkdir -p "$OUT"
cat > "$OUT/user-data" <<CLOUD
#cloud-config
users:
  - name: dev
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys:
      - ${PUBKEY}
# Nothing here is installed: see the header. Stated rather than implied, so a
# boot that takes minutes is not mistaken for a slow package mirror.
package_update: false
package_upgrade: false
CLOUD

if command -v shasum >/dev/null 2>&1; then
  HASH=$(shasum -a 256 "$OUT/user-data" | cut -c1-8)
else
  HASH=$(sha256sum "$OUT/user-data" | cut -c1-8)
fi
cat > "$OUT/meta-data" <<META
instance-id: lsm-vm-${HASH}-${ARCH}
local-hostname: lsm-vm
META
