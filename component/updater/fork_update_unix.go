//go:build unix

package updater

import (
	"os"
	"syscall"
)

// forkOwnedByCurrentUser reports whether the current user owns the file. Part
// of the fork-only core upgrade, see fork_update.go.
func forkOwnedByCurrentUser(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(stat.Uid) == os.Getuid()
}
