//go:build !unix

package updater

import "os"

// forkOwnedByCurrentUser cannot tell the owner here, so forkPrivateTempDir
// always takes a fresh directory. Part of the fork-only core upgrade, see
// fork_update.go.
func forkOwnedByCurrentUser(os.FileInfo) bool {
	return false
}
