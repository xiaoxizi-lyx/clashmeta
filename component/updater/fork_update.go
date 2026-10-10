package updater

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/metacubex/mihomo/constant/features"
	"github.com/metacubex/mihomo/log"
)

// Fork-only feature: core upgrades (POST /upgrade, the "upgrade core" button of
// the dashboards) come from this fork's own release instead of MetaCubeX/mihomo.
//
// The logic is kept in this file, away from update_core.go, so that rebasing
// onto upstream rarely conflicts. update_core.go only carries three single-line
// calls of the hooks below in Update.
//
// Everything here is switched on by forkReleaseURL, which only the fork's
// release workflow sets; any other build keeps the upstream behavior.

// forkReleaseURL is the release download directory holding version.txt and the
// upgrade packages, e.g. https://github.com/owner/repo/releases/download/build-Meta/.
// It is set at build time with
//
//	-ldflags "-X 'github.com/metacubex/mihomo/component/updater.forkReleaseURL=...'"
var forkReleaseURL string

// forkUpdateURL points the upgrade at the fork's release, whatever channel was
// asked for.
func forkUpdateURL(baseURL, versionURL string) (string, string) {
	if forkReleaseURL == "" {
		return baseURL, versionURL
	}
	base := strings.TrimSuffix(forkReleaseURL, "/") + "/"
	return base, base + "version.txt"
}

// forkCoreBaseName keeps the gvisor and the plain build apart, so that a build
// upgrades to its own variant. The name is both the package name prefix and the
// file name stored in the .gz header, e.g. mihomo-linux-arm64-gvisor-<version>.gz
// holding mihomo-linux-arm64-gvisor.
func forkCoreBaseName(name string) string {
	if forkReleaseURL == "" || !features.WithGVisor {
		return name
	}
	return name + "-gvisor"
}

// forkUpdateDirs moves the download and backup directories from next to the
// executable to the temporary directory ($TMPDIR, /tmp by default). On devices
// with little flash, such as OpenWrt routers, /tmp is a RAM-backed tmpfs: the
// upgrade then only needs room for the new executable on flash, and the backup
// is gone after a reboot instead of staying on flash. Windows keeps the upstream
// layout, as it backs up by renaming the running executable, which does not work
// across volumes.
//
// /tmp is shared with every local user, so both directories live in a private
// one (see forkPrivateTempDir): nobody else can plant a symlink there for the
// upgrade, often running as root, to write through. The backup keeps a fixed
// place in it, replaced by each upgrade. The download directory gets a name of
// its own per upgrade, as Update creates it and removes it when done: two
// upgrades at once then never remove each other's.
func forkUpdateDirs(backupDir, updateDir string) (string, string) {
	if forkReleaseURL == "" || runtime.GOOS == "windows" {
		return backupDir, updateDir
	}
	private, err := forkPrivateTempDir()
	if err != nil {
		log.Warnln("updater: no private directory in %s (%v), keeping the download and backup next to the executable", os.TempDir(), err)
		return backupDir, updateDir
	}
	update := fmt.Sprintf("update-%d-%d", os.Getpid(), time.Now().UnixNano())
	return filepath.Join(private, "backup"), filepath.Join(private, update)
}

// forkPrivateTempDir returns $TMPDIR/mihomo-meta-<uid>, a directory only the
// current user can write to, creating it if needed. If that name is taken by
// anything but such a directory of the current user's (another user's, a
// symlink, a file), it returns a fresh directory with a random name instead.
func forkPrivateTempDir() (string, error) {
	tmp := os.TempDir()
	dir := filepath.Join(tmp, fmt.Sprintf("mihomo-meta-%d", os.Getuid()))
	err := os.Mkdir(dir, 0o700)
	if err == nil {
		return dir, nil
	}
	if !errors.Is(err, fs.ErrExist) {
		return "", err
	}
	// Lstat does not follow a symlink, so IsDir is false for one.
	if info, err := os.Lstat(dir); err == nil && info.IsDir() && forkOwnedByCurrentUser(info) {
		if err = os.Chmod(dir, 0o700); err == nil {
			return dir, nil
		}
	}
	return os.MkdirTemp(tmp, "mihomo-meta-")
}
