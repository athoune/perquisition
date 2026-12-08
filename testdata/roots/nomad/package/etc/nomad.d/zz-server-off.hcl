# Sorts after the packaged nomad.hcl and tries to turn the server off. The daemon
# discards it: an empty value in a later file is ignored (SPECS.md §6.28), and
# this file is what makes that a row in `ignored[]` instead of a silent surprise.
server {
  enabled = false
}
