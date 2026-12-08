# Shared core for a qemu guest that runs Linux for this project.
#
# Included by each guest's Makefile, which sets GUEST, ARCH, IMAGE_URL and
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
# Everything mutable lives under $(STATE), which every guest gitignores.

ROOT      ?= $(abspath $(CURDIR)/../..)
STATE     ?= $(CURDIR)/run
ARCH      ?= amd64
IMAGE_URL ?=
IMAGE     ?= $(STATE)/$(notdir $(IMAGE_URL))
DISK      := $(STATE)/vm.qcow2
SEED      := $(STATE)/seed.iso
SSH_PORT  ?= 2222
SSH_PUBKEY ?= $(HOME)/.ssh/id_ed25519.pub
PIDFILE   := $(STATE)/qemu.pid
CONSOLE   := $(STATE)/console.log
KNOWN     := $(STATE)/known_hosts
SMP       ?= 4
MEM       ?= 4G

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

SSH_OPTS := -p $(SSH_PORT) -o UserKnownHostsFile=$(KNOWN) \
            -o StrictHostKeyChecking=accept-new -o BatchMode=yes \
            -o ConnectTimeout=3 -o LogLevel=ERROR
SSH := ssh $(SSH_OPTS) dev@127.0.0.1
SCP := scp -P $(SSH_PORT) -o UserKnownHostsFile=$(KNOWN) \
       -o StrictHostKeyChecking=accept-new -o BatchMode=yes
RSH := $(wordlist 2,$(words $(SSH)),$(SSH))

.PHONY: seed up wait down ssh console status reboot clean fresh distclean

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

$(DISK): $(IMAGE)
	@mkdir -p $(STATE)
	qemu-img create -f qcow2 -F qcow2 -b $(IMAGE) $@ 20G

up: $(SEED) $(DISK)
	@mkdir -p $(STATE)
	@command -v $(QEMU) >/dev/null || { echo "$(QEMU) is required (brew install qemu)" >&2; exit 1; }
	@if [ -f $(PIDFILE) ] && kill -0 "$$(cat $(PIDFILE))" 2>/dev/null; then \
	  echo "already running (pid $$(cat $(PIDFILE)))"; \
	else \
	  pgrep -f "hostfwd=tcp:127.0.0.1:$(SSH_PORT)-" >/dev/null && \
	    { echo "port $(SSH_PORT) is already forwarded by another qemu; set SSH_PORT=" >&2; exit 1; }; \
	  [ -z "$(FIRMWARE)" ] || [ -f "$(FIRMWARE)" ] || \
	    { echo "UEFI firmware not found at $(FIRMWARE); set FIRMWARE=" >&2; exit 1; }; \
	  $(QEMU) \
	    -machine $(MACHINE) $(ACCEL) \
	    -smp $(SMP) -m $(MEM) \
	    $(PFLASH) \
	    -drive file=$(DISK),if=virtio \
	    -drive file=$(SEED),if=virtio,format=raw,media=cdrom \
	    -nic user,hostfwd=tcp:127.0.0.1:$(SSH_PORT)-:22 \
	    -display none -serial file:$(CONSOLE) \
	    -daemonize -pidfile $(PIDFILE) || exit 1; \
	  [ -s $(PIDFILE) ] || { echo "qemu started but wrote no pidfile" >&2; exit 1; }; \
	  echo "started (pid $$(cat $(PIDFILE)), console $(CONSOLE))"; \
	fi
	@$(MAKE) --no-print-directory wait

wait:
	@i=0; until $(SSH) true 2>/dev/null; do \
	  i=$$((i+1)); \
	  if [ $$i -ge 90 ]; then echo "no ssh after 180s — see $(CONSOLE)" >&2; exit 1; fi; \
	  sleep 2; \
	done
	@echo "sshd up; waiting for cloud-init"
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

clean: down
	rm -f $(SEED) $(STATE)/user-data $(STATE)/meta-data $(KNOWN) $(CONSOLE) $(PIDFILE)

fresh: clean
	rm -f $(DISK)

distclean: fresh
	rm -f $(IMAGE)
