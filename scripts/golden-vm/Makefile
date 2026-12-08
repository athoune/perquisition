# A local amd64 host for the golden suite (SPECS.md §11).
#
# `make golden-update` writes the baselines of the machine that runs it and
# refuses an emulated architecture, so an arm64 laptop has no local way to
# regenerate testdata/golden/amd64/: that is the amd64 workflow's job, and it
# costs a CI round-trip plus an artifact download. A full-system qemu guest is
# an amd64 host in the only sense that matters here — a real x86_64 kernel, no
# binfmt interpreter in the way — and it has been checked to produce the same
# bytes as the runner (twelve files, identical sha256; scripts/golden-vm/README.md).
#
# Everything mutable lives in run/, which is gitignored: the cloud image, the
# overlay disk, the seed ISO, the generated cloud-config, this VM's own
# known_hosts, the pidfile and the console.
#
#   make up            # boot and wait until cloud-init has finished (first
#                      # boot installs docker and the Go minor go.mod asks for)
#   make golden        # sync the tree, compare the amd64 baselines in the guest
#   make golden-update # regenerate them in the guest and fetch them back
#   make ssh | console | status | down
#   make clean         # drop the seed, the keys and the logs (keeps the disk)
#   make fresh         # ... and the disk: a brand-new guest, new host keys
#
# Run in LANG=C: nothing here parses make's own messages, but a localised
# `make` changes the wording of errors a reader is meant to copy.

ROOT      := $(abspath $(CURDIR)/../..)
STATE     ?= $(CURDIR)/run
ARCH      ?= amd64
RELEASE   ?= noble
IMAGE_URL ?= https://cloud-images.ubuntu.com/$(RELEASE)/current/$(RELEASE)-server-cloudimg-$(ARCH).img
IMAGE     ?= $(STATE)/$(notdir $(IMAGE_URL))
DISK      := $(STATE)/vm.qcow2
SEED      := $(STATE)/seed.iso
SSH_PORT  ?= 2222
SSH_PUBKEY ?= $(HOME)/.ssh/id_ed25519.pub
PIDFILE   := $(STATE)/qemu.pid
CONSOLE   := $(STATE)/console.log
KNOWN     := $(STATE)/known_hosts

# BatchMode everywhere: a prompt in a Makefile recipe is a hang. `accept-new`
# records the key on first contact and still *refuses* a changed one, which is
# what a rebuilt guest looks like — a warning worth keeping, unlike
# StrictHostKeyChecking=no. The file is this VM's, never ~/.ssh/known_hosts:
# `[127.0.0.1]:2222` is also how the *next* guest would be reached.
SSH_OPTS := -p $(SSH_PORT) -o UserKnownHostsFile=$(KNOWN) \
            -o StrictHostKeyChecking=accept-new -o BatchMode=yes \
            -o ConnectTimeout=3 -o LogLevel=ERROR
SSH := ssh $(SSH_OPTS) dev@127.0.0.1

# What the guest needs from this tree: the module and its vendor/ (the harness
# builds with `go build`, twice, for the two architectures it can be given), and
# the baselines, so the same guest can compare as well as regenerate.
SYNC := go.mod go.sum vendor cmd internal scripts/golden.py testdata/golden

.PHONY: up wait down ssh console status sync golden golden-update fetch seed clean fresh distclean

up: $(SEED) $(DISK)
	@mkdir -p $(STATE)
	@command -v qemu-system-x86_64 >/dev/null || \
	  { echo "qemu-system-x86_64 is required (brew install qemu)" >&2; exit 1; }
	@if [ -f $(PIDFILE) ] && kill -0 "$$(cat $(PIDFILE))" 2>/dev/null; then \
	  echo "already running (pid $$(cat $(PIDFILE)))"; \
	else \
	  pgrep -f "hostfwd=tcp:127.0.0.1:$(SSH_PORT)-" >/dev/null && \
	    { echo "port $(SSH_PORT) is already forwarded by another qemu; set SSH_PORT=" >&2; exit 1; }; \
	  qemu-system-x86_64 \
	    -machine q35 -cpu max -smp 4 -m 4G \
	    -accel tcg,thread=multi \
	    -drive file=$(DISK),if=virtio \
	    -drive file=$(SEED),if=virtio,format=raw,media=cdrom \
	    -nic user,hostfwd=tcp:127.0.0.1:$(SSH_PORT)-:22 \
	    -display none -serial file:$(CONSOLE) \
	    -daemonize -pidfile $(PIDFILE); \
	  echo "started (pid $$(cat $(PIDFILE)), console $(CONSOLE))"; \
	fi
	@$(MAKE) --no-print-directory wait

# Readiness is two gates, and neither of them is the forwarded port: qemu binds
# it when it starts, so `nc -z 127.0.0.1 $(SSH_PORT)` answers seconds before the
# guest has an sshd (measured: open at 5s, ssh at 47s). sshd in turn is up
# *before* cloud-init has installed docker and go, so `cloud-init status --wait`
# is the second gate — it blocks until runcmd is done and returns at once on an
# already-provisioned guest.
wait:
	@i=0; until $(SSH) true 2>/dev/null; do \
	  i=$$((i+1)); \
	  if [ $$i -ge 90 ]; then echo "no ssh after 180s — see $(CONSOLE)" >&2; exit 1; fi; \
	  sleep 2; \
	done
	@echo "sshd up; waiting for cloud-init (first boot installs docker and go)"
	@$(SSH) 'sudo cloud-init status --wait' >/dev/null || \
	  { echo "cloud-init failed — see the guest's /var/log/cloud-init-output.log" >&2; exit 1; }
	@$(SSH) 'printf "guest: %s, docker %s, %s\n" "$$(uname -m)" \
	  "$$(docker --version | cut -d" " -f3 | tr -d ,)" "$$(go version | cut -d" " -f3)"'

seed: $(SEED)

$(SEED): seed.sh $(ROOT)/go.mod $(SSH_PUBKEY)
	@mkdir -p $(STATE)
	@OUT=$(STATE) ARCH=$(ARCH) SSH_PUBKEY=$(SSH_PUBKEY) sh seed.sh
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

down:
	@if [ -f $(PIDFILE) ]; then \
	  if kill "$$(cat $(PIDFILE))" 2>/dev/null; then echo "stopped"; \
	  else echo "pid $$(cat $(PIDFILE)) was already gone (stale pidfile)"; fi; \
	  rm -f $(PIDFILE); \
	else echo "not running"; fi

ssh:
	@ssh -t $(SSH_OPTS) dev@127.0.0.1 'bash -l'

console:
	@tail -f $(CONSOLE)

status:
	@$(SSH) 'uname -m; docker --version; go version; cloud-init status' || \
	  echo "not reachable (make up)"

clean: down
	rm -f $(SEED) $(STATE)/user-data $(STATE)/meta-data $(KNOWN) $(CONSOLE) $(PIDFILE)

fresh: clean
	rm -f $(DISK)

distclean: fresh
	rm -f $(IMAGE)
