# A local amd64 host for the golden suite (SPECS.md §11).
#
# `make golden-update` writes the baselines of the machine that runs it and
# refuses an emulated architecture, so an arm64 laptop has no local way to
# regenerate testdata/golden/amd64/: that is the amd64 workflow's job, and it
# costs a CI round-trip plus an artifact download. A full-system qemu guest is
# an amd64 host in the only sense that matters here — a real x86_64 kernel, no
# binfmt interpreter in the way — and it has been checked to produce the same
# bytes as the runner (twelve files, identical sha256).
#
# The boot, readiness and ssh core is ../vm.mk; this file supplies an Ubuntu
# amd64 guest and the golden targets on top. README.md has the rest.

GUEST       := golden-vm (Ubuntu $(RELEASE) amd64)
# The cache key for this guest: $(CACHE)/perquisition/golden-vm-$(ARCH). A
# second guest of the same architecture needs its own STATE= (README.md).
GUEST_NAME  := golden-vm
ARCH        ?= amd64
RELEASE     ?= noble
IMAGE_URL   ?= https://cloud-images.ubuntu.com/$(RELEASE)/current/$(RELEASE)-server-cloudimg-$(ARCH).img
SEED_SCRIPT := $(CURDIR)/seed.sh
SSH_PORT    ?= 2222

include ../vm.mk

# What the guest needs from this tree: the module and its vendor/ (the harness
# builds with `go build`), and the baselines, so the same guest can compare as
# well as regenerate.
SYNC := go.mod go.sum vendor cmd internal scripts/golden.py testdata/golden

# The guest has AppArmor enabled (its Ubuntu kernel), so it also serves the
# qualification of that collector: the golden compares an *image* through a
# container, where /sys/module/apparmor is the host's and the row is stripped.
ONLY ?= apparmor,selinux,init,machine

.PHONY: sync golden golden-update fetch qual

# The harness runs *inside* the guest, not through DOCKER_HOST: the golden files
# are mounted into the containers with `-v <absolute path>`, and a remote daemon
# resolves that path on its own side, where the tree is not. Running here also
# keeps the Go toolchain local to the kernel that will judge it.
sync:
	@tar --no-xattrs -C $(ROOT) -czf - $(SYNC) | \
	  $(SSH) 'mkdir -p ~/pq && tar -xzf - -C ~/pq'
	@echo "synced $(words $(SYNC)) path(s) to the guest"

golden:
	@$(MAKE) --no-print-directory sync
	@$(SSH) 'cd ~/pq && python3 scripts/golden.py $(if $(STRICT),--strict,)'

golden-update:
	@$(MAKE) --no-print-directory sync
	@$(SSH) 'cd ~/pq && python3 scripts/golden.py --update'
	@$(MAKE) --no-print-directory fetch
	@echo "now read the diff: git -C $(ROOT) diff --stat testdata/golden/$(ARCH)"

fetch:
	@$(SSH) 'cd ~/pq && tar -czf - testdata/golden/$(ARCH)' | tar -C $(ROOT) -xzf -
	@echo "fetched testdata/golden/$(ARCH) from the guest"

# AppArmor is the guest's, not the image's: run the probe live, as root, so the
# profile set and `aa-status` are readable (as `nobody` both are refused, which
# is the collector's documented degradation).
qual:
	@$(SSH) 'cd ~/pq && sudo ./bin/perquisition-linux-$(ARCH) --only $(ONLY) --sample 0 2>/dev/null' \
	  | python3 $(ROOT)/scripts/show-audit.py
