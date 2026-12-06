//go:build !unix

package ssh

import "io/fs"

// fileUID has no answer on a platform whose stat carries no owner: the
// published `owned_by_root` is null, which says the probe could not look,
// never that the owner is fine (§1.3).
func fileUID(info fs.FileInfo) (uint32, bool) {
	return 0, false
}
