# The shape of the file HashiCorp's package installs (Nomad 2.1.1): one node,
# both modes, and a data directory under /opt. Reproduced rather than copied —
# the packaged file is BUSL-1.1 — but it is the layout that file produces, and a
# checked-in tree is a host (SPECS.md §11).
data_dir  = "/opt/nomad/data"
bind_addr = "0.0.0.0"

server {
  enabled          = true
  bootstrap_expect = 1
}

client {
  enabled = true
  servers = ["127.0.0.1"]
}
