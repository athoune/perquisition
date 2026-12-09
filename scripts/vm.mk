# Shared core for a qemu guest that runs Linux for this project.
#
# Included by each guest's Makefile, which sets GUEST_NAME, ARCH, IMAGE_URL and
# SEED_SCRIPT and then adds its own targets. Two things live here because they
# must not drift between guests:
#
#   - readiness is not the forwarded port. qemu binds the host port when it
#     starts and slirp accepts the connection seconds before the guest has an
#     sshd (measured: open at 5s, ssh at 47s). `wait` therefore probes an actual
#     ssh command and then `cloud-init status --wait`, because sshd comes up
#     before cloud-init has finished provisioning.
#   - host keys belong to the guest, not to ~/.ssh/known_hosts. cloud-init
#     generates them on first boot, so a rebuilt disk is a new key behind the
#     same host:port; each guest keeps its own known_hosts with `accept-new`,
#     which records the key and still refuses a changed one.
#
# Everything mutable lives under $(STATE) — and $(STATE) lives outside the
# repository. A guest costs a 592 MB download and a ~8 min cloud-init pass under
# TCG, so it must outlive the worktree that provisioned it: `git worktree remove`
# used to take the guest with it (issue #79). The default is keyed by guest and
# architecture, so two worktrees of this repository share one provisioned guest
# instead of paying that twice. Two guests of the same architecture *at the same
# time* are the case STATE= exists for; keep the override outside the tree too.
#
# The forwarded port is a record, not a constant, for the same reason: two
# guests must not collide on 127.0.0.1:2222. `up` picks the first free port at
# or above SSH_PORT and writes it to $(PORTFILE); every other target reads that
# file, so a guest that had to move keeps answering.

VM_DIR      := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))

ROOT        ?= $(abspath $(CURDIR)/../..)
GUEST_NAME  ?= guest
CACHE       ?= $(or $(XDG_CACHE_HOME),$(HOME)/.cache)
CACHE_ROOT  ?= $(CACHE)/perquisition
STATE       ?= $(CACHE_ROOT)/$(GUEST_NAME)-$(ARCH)
ARCH        ?= amd64
IMAGE_URL   ?=
IMAGE       ?= $(STATE)/$(notdir $(IMAGE_URL))
DISK        := $(STATE)/vm.qcow2
SEED        := $(STATE)/seed.iso
PIDFILE     := $(STATE)/qemu.pid
CONSOLE     := $(STATE)/console.log
KNOWN       := $(STATE)/known_hosts
PORTFILE    := $(STATE)/ssh_port
SSH_PORT    ?= 2222
# The port the guest is on: `up` records the one it bound in $(PORTFILE), and
# the next pick prefers it, so a guest that had to move keeps its port while it
# can instead of drifting on every restart.
PORT        := $(or $(shell cat $(PORTFILE) 2>/dev/null),$(SSH_PORT))
SSH_PUBKEY  ?= $(HOME)/.ssh/id_ed25519.pub
SMP         ?= 4
MEM         ?= 4G

# Files a guest keeps in $(STATE) besides the ones above (`lsm-vm` puts the probe
# binary there). `distclean` drops them too, so the directory really is empty.
EXTRA_STATE ?=

# arm64 guests are hardware-accelerated on Apple silicon (hvf), amd64 guests are
# not: there is no hvf for a foreign architecture, so they run under TCG and pay
# for it in wall-clock time. arm64 cloud images are UEFI-only, hence EDK2 — and
# the pflash drive is a whole variable rather than a $(if) in the recipe, because
# the commas in a -drive spec are make's own argument separators (a $(if) there
# silently passes `-drive if=pflash` and nothing else, and qemu then fails with
# "can't get size of pflash0 block backend").
ifeq ($(ARCH),arm64)
QEMU      := qemu-system-aarch64
MACHINE   := virt
ACCEL     := -accel hvf -cpu host
FIRMWARE  := $(abspath $(dir $(shell command -v qemu-system-aarch64))../share/qemu/edk2-aarch64-code.fd)
PFLASH    := -drive if=pflash,format=raw,readonly=on,file=$(FIRMWARE)
else
QEMU      := qemu-system-x86_64
MACHINE   := q35
ACCEL     := -accel tcg,thread=multi -cpu max
FIRMWARE  :=
PFLASH    :=
endif

SSH_OPTS := -p $(PORT) -o UserKnownHostsFile=$(KNOWN) \
            -o StrictHostKeyChecking=accept-new -o BatchMode=yes \
            -o ConnectTimeout=3 -o LogLevel=ERROR
SSH := ssh $(SSH_OPTS) dev@127.0.0.1
SCP := scp -P $(PORT) -o UserKnownHostsFile=$(KNOWN) \
       -o StrictHostKeyChecking=accept-new -o BatchMode=yes
RSH := $(wordlist 2,$(words $(SSH)),$(SSH))

.PHONY: seed up wait down ssh console status state reboot clean fresh distclean

seed: $(SEED)

$(SEED): $(SEED_SCRIPT) $(SSH_PUBKEY)
	@mkdir -p $(STATE)
	@OUT=$(STATE) ARCH=$(ARCH) SSH_PUBKEY=$(SSH_PUBKEY) $(SEED_VARS) sh $(SEED_SCRIPT)
	@command -v mkisofs >/dev/null || \
	  { echo "mkisofs is needed to build the NoCloud seed (brew install cdrtools)" >&2; exit 1; }
	@cd $(STATE) && mkisofs -quiet -output seed.iso -volid cidata -joliet \
	  -rock user-data meta-data
	@echo "seed: $(SEED) (instance $$(sed -n 's/^instance-id: //p' $(STATE)/meta-data))"

$(IMAGE):
	@mkdir -p $(STATE)
	@echo "pulling $(IMAGE_URL)"
	@curl -fLo $@.part $(IMAGE_URL) && mv $@.part $@

# The overlay records its backing file by path, so a moved state directory needs
# `qemu-img rebase` — `make state` prints where both now live.
$(DISK): $(IMAGE)
	@mkdir -p $(STATE)
	qemu-img create -f qcow2 -F qcow2 -b $(IMAGE) $@ 20G

up: $(SEED) $(DISK)
	@mkdir -p $(STATE)
	@command -v $(QEMU) >/dev/null || { echo "$(QEMU) is required (brew install qemu)" >&2; exit 1; }
	@if [ -f $(PIDFILE) ] && kill -0 "$$(cat $(PIDFILE))" 2>/dev/null; then \
	  [ -f $(PORTFILE) ] || echo "warning: $(PORTFILE) is missing; $(PORT) is the preferred port, not necessarily the bound one" >&2; \
	  echo "already running (pid $$(cat $(PIDFILE)), port $(PORT), state $(STATE))"; \
	else \
	  port=$$(sh $(VM_DIR)/vm-port.sh $(PORT) $(CACHE_ROOT)) || exit 1; \
	  printf '%s\n' "$$port" > $(PORTFILE); \
	  [ -z "$(FIRMWARE)" ] || [ -f "$(FIRMWARE)" ] || \
	    { echo "UEFI firmware not found at $(FIRMWARE); set FIRMWARE=" >&2; exit 1; }; \
	  $(QEMU) \
	    -machine $(MACHINE) $(ACCEL) \
	    -smp $(SMP) -m $(MEM) \
	    $(PFLASH) \
	    -drive file=$(DISK),if=virtio \
	    -drive file=$(SEED),if=virtio,format=raw,media=cdrom \
	    -nic user,hostfwd=tcp:127.0.0.1:$$port-:22 \
	    -display none -serial file:$(CONSOLE) \
	    -daemonize -pidfile $(PIDFILE) || exit 1; \
	  [ -s $(PIDFILE) ] || { echo "qemu started but wrote no pidfile" >&2; exit 1; }; \
	  echo "started (pid $$(cat $(PIDFILE)), port $$port, console $(CONSOLE))"; \
	fi
	@$(MAKE) --no-print-directory wait

wait:
	@i=0; until $(SSH) true 2>/dev/null; do \
	  i=$$((i+1)); \
	  if [ $$i -ge 90 ]; then echo "no ssh on port $(PORT) after 180s — see $(CONSOLE)" >&2; exit 1; fi; \
	  sleep 2; \
	done
	@echo "sshd up on port $(PORT); waiting for cloud-init"
	@$(SSH) 'sudo cloud-init status --wait' >/dev/null || \
	  { echo "cloud-init failed — see the guest's /var/log/cloud-init-output.log" >&2; exit 1; }
	@$(SSH) 'printf "guest: %s %s\n" "$$(uname -m)" "$$(uname -r)"'

down:
	@if [ -f $(PIDFILE) ]; then \
	  if kill "$$(cat $(PIDFILE))" 2>/dev/null; then echo "stopped"; \
	  else echo "pid $$(cat $(PIDFILE)) was already gone (stale pidfile)"; fi; \
	  rm -f $(PIDFILE); \
	else echo "not running"; fi

# A cold reboot for a state a guest can only show after one (SELinux comes from
# the kernel command line). Same two gates: ssh first, then cloud-init.
reboot:
	@$(SSH) 'sudo systemctl reboot' || true
	@sleep 5
	@$(MAKE) --no-print-directory wait

ssh:
	@ssh -t $(SSH_OPTS) dev@127.0.0.1 'bash -l'

console:
	@tail -f $(CONSOLE)

status:
	@$(SSH) 'uname -m; uname -r; cloud-init status' || echo "not reachable (make up)"

# Where the guest actually lives. It is in your cache, not in the worktree, and
# a reader must be able to find it and delete it — `make distclean` does that,
# but this is the path to hand to `du` or `rm`.
state:
	@echo "$(STATE)"

clean: down
	@echo "dropping seed, keys and logs under $(STATE) (the disk stays)"
	rm -f $(SEED) $(STATE)/user-data $(STATE)/meta-data $(KNOWN) $(CONSOLE) $(PIDFILE) $(PORTFILE)

fresh: clean
	@echo "dropping the disk $(DISK) (the base image stays)"
	rm -f $(DISK)

distclean: fresh
	@echo "dropping the base image $(IMAGE)$(if $(EXTRA_STATE), and $(EXTRA_STATE))"
	rm -f $(IMAGE) $(EXTRA_STATE)
	@rmdir $(STATE) 2>/dev/null || \
	  echo "$(STATE) is not empty: something this Makefile did not put there is still in it"
