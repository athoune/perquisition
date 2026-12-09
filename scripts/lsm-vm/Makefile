# A purpose-built guest for the collectors whose bottom half a container cannot
# see. Today: SELinux, on Rocky Linux.
#
# The golden suite runs distributions as containers, and a container cannot
# reach a security module's *runtime* state: /sys in a container is a fresh
# sysfs mount, and selinuxfs is a separate filesystem mounted beneath it on the
# host, so every committed baseline says `skipped` — the fedora image does not
# even ship /etc/selinux/config. AppArmor is the same class of fact and is
# qualified on ../golden-vm's Ubuntu guest, which has it enabled. SELinux needs
# a host that boots with it, hence this guest.
#
# Nothing is installed here. The probe is a static binary, copied in and run
# live as root, because the point is to read the guest's kernel rather than an
# image's files. On Apple silicon an arm64 guest runs with hvf — native speed —
# unlike the amd64 guest ../golden-vm needs.
#
# The boot and ssh core is ../vm.mk; README.md carries the state matrix.

GUEST       := rocky-selinux ($(ARCH))
# The cache key for this guest: $(CACHE)/perquisition/lsm-vm-$(ARCH).
GUEST_NAME  := lsm-vm
ARCH        ?= arm64
RELEASE     ?= 10
IMAGE_URL   ?= https://download.rockylinux.org/pub/rocky/$(RELEASE)/images/aarch64/Rocky-$(RELEASE)-GenericCloud-Base.latest.aarch64.qcow2
SEED_SCRIPT := $(CURDIR)/seed.sh
SSH_PORT    ?= 2223

include ../vm.mk

ONLY  ?= selinux,apparmor,init,machine
PROBE := $(STATE)/perquisition-linux-$(ARCH)
# The probe binary is the one thing this guest keeps in $(STATE) that the core
# does not know about; `make distclean` drops it with the rest.
EXTRA_STATE := $(PROBE)

.PHONY: probe-build probe qual permissive enforcing boot-not-booted boot-disabled restore

probe-build:
	@mkdir -p $(STATE)
	@cd $(ROOT) && CGO_ENABLED=0 GOOS=linux GOARCH=$(ARCH) go build \
	  -trimpath -buildvcs=false -ldflags "-s -w" -o $(PROBE) ./cmd/perquisition
	@echo "built $(notdir $(PROBE))"

# Live and as root: half of the runtime answer is root-only (the profile list,
# the audit netlink), and this guest exists for exactly that half.
probe: probe-build
	@$(SCP) -q $(PROBE) dev@127.0.0.1:/tmp/perquisition
	@$(SSH) 'chmod +x /tmp/perquisition && sudo /tmp/perquisition --only $(ONLY) --sample 0 2>/dev/null' \
	  | python3 $(ROOT)/scripts/show-audit.py

qual: probe

# A mode change needs no reboot: the running policy takes it.
permissive:
	@$(SSH) 'sudo setenforce 0 && getenforce'
	@$(MAKE) --no-print-directory probe

enforcing:
	@$(SSH) 'sudo setenforce 1 && getenforce'

# Configured enforcing, booted with selinux=0: `not_booted`, not `disabled`, and
# the state a parser gets wrong by averaging the config with the runtime.
boot-not-booted:
	@$(SSH) 'sudo grubby --update-kernel=ALL --args="selinux=0" && \
	  sudo sed -i "s/^SELINUX=.*/SELINUX=enforcing/" /etc/selinux/config && \
	  printf "config: %s\ncmdline: %s\n" "$$(grep ^SELINUX= /etc/selinux/config)" "$$(cat /proc/cmdline)"'
	@$(MAKE) --no-print-directory reboot
	@$(MAKE) --no-print-directory probe

# The intent says disabled and the boot agrees: the other state.
boot-disabled:
	@$(SSH) 'sudo grubby --update-kernel=ALL --args="selinux=0" && \
	  sudo sed -i "s/^SELINUX=.*/SELINUX=disabled/" /etc/selinux/config && \
	  printf "config: %s\n" "$$(grep ^SELINUX= /etc/selinux/config)"'
	@$(MAKE) --no-print-directory reboot
	@$(MAKE) --no-print-directory probe

restore:
	@$(SSH) 'sudo grubby --update-kernel=ALL --remove-args="selinux=0"; \
	  sudo sed -i "s/^SELINUX=.*/SELINUX=enforcing/" /etc/selinux/config; \
	  grep ^SELINUX= /etc/selinux/config'
	@$(MAKE) --no-print-directory reboot
