package updater

// Tests for the fork-only core upgrade from the fork's own release. TestForkUpdate
// runs Update against a local copy of the release, so a rebase that applies
// cleanly but drops or bypasses one of the hooks in update_core.go is caught
// before release. The package names it expects are the ones the release
// workflow (.github/workflows/fork-sync-build.yml) publishes.

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/metacubex/mihomo/constant/features"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func setForkReleaseURL(t *testing.T, url string) {
	old := forkReleaseURL
	forkReleaseURL = url
	t.Cleanup(func() { forkReleaseURL = old })
}

func TestForkUpdateDisabled(t *testing.T) {
	setForkReleaseURL(t, "")

	baseURL, versionURL := forkUpdateURL(baseReleaseURL, versionReleaseURL)
	assert.Equal(t, baseReleaseURL, baseURL)
	assert.Equal(t, versionReleaseURL, versionURL)

	assert.Equal(t, "mihomo-linux-arm64", forkCoreBaseName("mihomo-linux-arm64"))

	backupDir, updateDir := forkUpdateDirs("/opt/mihomo/meta-backup", "/opt/mihomo/meta-update")
	assert.Equal(t, "/opt/mihomo/meta-backup", backupDir)
	assert.Equal(t, "/opt/mihomo/meta-update", updateDir)
}

func TestForkUpdate(t *testing.T) {
	// The package names the release workflow publishes; amd64 is built with
	// GOAMD64=v3, which the updater reads back from the build info.
	exeNames := map[string]string{
		"arm64": "mihomo-linux-arm64",
		"amd64": "mihomo-linux-amd64-v3",
	}
	exeName, ok := exeNames[runtime.GOARCH]
	if runtime.GOOS != "linux" || !ok || (runtime.GOARCH == "amd64" && features.GOAMD64 != "v3") {
		const reason = "the fork's release only serves linux/arm64 and linux/amd64 (GOAMD64=v3)"
		// The release workflow sets FORK_RELEASE_TARGET on every target it
		// publishes: there a skip would hide a build the updater cannot find.
		if os.Getenv("FORK_RELEASE_TARGET") != "" {
			t.Fatalf("%s, got %s/%s GOAMD64=%q", reason, runtime.GOOS, runtime.GOARCH, features.GOAMD64)
		}
		t.Skip(reason)
	}

	const latest = "meta-forktest"
	if features.WithGVisor {
		exeName += "-gvisor"
	}
	oldExe := []byte("old executable")
	newExe := []byte("new executable")

	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Name = exeName // what gzip records when compressing a file of this name
	_, err := zw.Write(newExe)
	require.NoError(t, err)
	require.NoError(t, zw.Close())

	versionPath := "/download/build-Meta/version.txt"
	packagePath := "/download/build-Meta/" + exeName + "-" + latest + ".gz"
	served := map[string][]byte{
		versionPath: []byte(latest + "\n"),
		packagePath: gz.Bytes(),
	}
	var mu sync.Mutex
	var requested []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requested = append(requested, r.URL.Path)
		mu.Unlock()
		body, ok := served[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(server.Close)
	setForkReleaseURL(t, server.URL+"/download/build-Meta") // no trailing slash on purpose

	for _, channel := range []string{"", ReleaseChannel, AlphaChannel} {
		t.Run("channel="+channel, func(t *testing.T) {
			mu.Lock()
			requested = nil
			mu.Unlock()
			exeDir := t.TempDir()
			exePath := filepath.Join(exeDir, "mihomo")
			require.NoError(t, os.WriteFile(exePath, oldExe, 0o751))
			tmpDir := t.TempDir()
			t.Setenv("TMPDIR", tmpDir)

			require.NoError(t, (&CoreUpdater{}).Update(exePath, channel, false))

			mu.Lock()
			assert.Equal(t, []string{versionPath, packagePath}, requested)
			mu.Unlock()

			content, err := os.ReadFile(exePath)
			require.NoError(t, err)
			assert.Equal(t, newExe, content)
			info, err := os.Stat(exePath)
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0o751), info.Mode().Perm())

			// backup and download live in a private directory in TMPDIR, the
			// download is removed, nothing is left next to the executable
			private := filepath.Join(tmpDir, fmt.Sprintf("mihomo-meta-%d", os.Getuid()))
			backup, err := os.ReadFile(filepath.Join(private, "backup", "mihomo"))
			require.NoError(t, err)
			assert.Equal(t, oldExe, backup)
			info, err = os.Stat(private)
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0o700), info.Mode().Perm())
			entries, err := os.ReadDir(private)
			require.NoError(t, err)
			require.Len(t, entries, 1)
			assert.Equal(t, "backup", entries[0].Name())
			entries, err = os.ReadDir(exeDir)
			require.NoError(t, err)
			require.Len(t, entries, 1)
			assert.Equal(t, "mihomo", entries[0].Name())
		})
	}
}

func TestForkUpdateDirs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows keeps the upstream layout")
	}
	setForkReleaseURL(t, "https://example.com/download/build-Meta/")
	tmpDir := t.TempDir()
	t.Setenv("TMPDIR", tmpDir)
	private := filepath.Join(tmpDir, fmt.Sprintf("mihomo-meta-%d", os.Getuid()))

	// created private, the download directory left for Update to create
	backupDir, updateDir := forkUpdateDirs("/opt/mihomo/meta-backup", "/opt/mihomo/meta-update")
	assert.Equal(t, filepath.Join(private, "backup"), backupDir)
	assert.Equal(t, private, filepath.Dir(updateDir))
	assert.NoDirExists(t, updateDir)
	info, err := os.Stat(private)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), info.Mode().Perm())

	// reused, and tightened, while it is the user's own directory; every
	// upgrade gets a download directory of its own
	require.NoError(t, os.Chmod(private, 0o755))
	backupAgain, updateAgain := forkUpdateDirs("/opt/mihomo/meta-backup", "/opt/mihomo/meta-update")
	assert.Equal(t, backupDir, backupAgain)
	assert.NotEqual(t, updateDir, updateAgain)
	info, err = os.Stat(private)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), info.Mode().Perm())

	// never followed through a symlink or taken over from a file: a fresh
	// directory replaces it
	for name, plant := range map[string]func(string) error{
		"symlink": func(path string) error { return os.Symlink(t.TempDir(), path) },
		"file":    func(path string) error { return os.WriteFile(path, nil, 0o600) },
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, os.RemoveAll(private))
			require.NoError(t, plant(private))
			backupDir, updateDir := forkUpdateDirs("/opt/mihomo/meta-backup", "/opt/mihomo/meta-update")
			fresh := filepath.Dir(backupDir)
			assert.NotEqual(t, private, fresh)
			assert.Equal(t, tmpDir, filepath.Dir(fresh))
			assert.Equal(t, fresh, filepath.Dir(updateDir))
			info, err := os.Lstat(fresh)
			require.NoError(t, err)
			assert.True(t, info.IsDir())
			assert.Equal(t, os.FileMode(0o700), info.Mode().Perm())
		})
	}
}

// The release workflow (fork-sync-build.yml, MAX_UPGRADE_SIZE) refuses upgrade
// packages the updater would reject; keep the two limits equal.
func TestForkUpdatePackageLimit(t *testing.T) {
	assert.EqualValues(t, 32*1024*1024, MaxPackageFileSize)
}
