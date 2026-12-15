package installer_test

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"fmt"
	"github.com/domehahn/skpm/v2/internal/admission"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/domehahn/skpm/v2/internal/archive"
	"github.com/domehahn/skpm/v2/internal/cache"
	"github.com/domehahn/skpm/v2/internal/installer"
	"github.com/domehahn/skpm/v2/internal/lockfile"
	"github.com/domehahn/skpm/v2/internal/skill"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func buildTestZIP(t *testing.T, files map[string]string) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "test-*.zip")
	require.NoError(t, err)
	defer f.Close()
	zw := zip.NewWriter(f)
	for name, content := range files {
		w, err := zw.Create(name)
		require.NoError(t, err)
		_, err = w.Write([]byte(content))
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	return f.Name()
}

func buildTestLockFile(name, version, sourceURL, sha256 string) *lockfile.LockFile {
	lf := lockfile.New()
	lf.Upsert(lockfile.SkillLock{
		Name:        name,
		Version:     version,
		Source:      "github",
		DownloadURL: sourceURL,
		SHA256:      sha256,
		InstalledTo: []string{"skills/" + name},
	})
	return lf
}

// Extraction itself (atomic swap, path containment, zip-slip rejection) is
// covered by tests/unit/archive/zip_test.go against the shared
// internal/archive package every extraction path in skpm — including this
// installer — now goes through. These tests only cover that
// installer.Install actually invokes it.
func TestAtomicUnzip(t *testing.T) {
	zipPath := buildTestZIP(t, map[string]string{
		"SKILL.md":   "# Hello",
		"skill.yaml": "name: test",
	})
	dest := filepath.Join(t.TempDir(), "installed")
	require.NoError(t, archive.AtomicExtract(zipPath, dest, ""))
	assert.FileExists(t, filepath.Join(dest, "SKILL.md"))
	assert.FileExists(t, filepath.Join(dest, "skill.yaml"))
}

func TestAtomicUnzipReplaces(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "skill")
	require.NoError(t, os.MkdirAll(dest, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dest, "old.txt"), []byte("old"), 0o644))

	zipPath := buildTestZIP(t, map[string]string{"SKILL.md": "new"})
	require.NoError(t, archive.AtomicExtract(zipPath, dest, ""))

	assert.FileExists(t, filepath.Join(dest, "SKILL.md"))
	assert.NoFileExists(t, filepath.Join(dest, "old.txt"))
}

func TestAtomicUnzipInvalidZIP(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "bad.zip")
	require.NoError(t, os.WriteFile(bad, []byte("not a zip"), 0o644))
	err := archive.AtomicExtract(bad, filepath.Join(t.TempDir(), "dest"), "")
	assert.Error(t, err)
}

func TestResolvePaths(t *testing.T) {
	tests := []struct {
		name      string
		platforms []skill.Platform
		wantPaths []string
	}{
		{
			name:      "claude-code",
			platforms: []skill.Platform{skill.PlatformClaudeCode},
			wantPaths: []string{".claude/skills/my-skill"},
		},
		{
			name:      "gitlab-duo",
			platforms: []skill.Platform{skill.PlatformGitLabDuo},
			wantPaths: []string{"skills/my-skill", ".agents/skills/my-skill"},
		},
		{
			name:      "dedup: gitlab-duo + codex share .agents/skills",
			platforms: []skill.Platform{skill.PlatformGitLabDuo, skill.PlatformCodex},
			wantPaths: []string{"skills/my-skill", ".agents/skills/my-skill"},
		},
		{
			name:      "github-copilot",
			platforms: []skill.Platform{skill.PlatformGitHubCopilot},
			wantPaths: []string{".github/skills/my-skill"},
		},
		{
			name:      "all expands to every platform",
			platforms: []skill.Platform{skill.PlatformAll},
			wantPaths: []string{".claude/skills/my-skill", "skills/my-skill", ".agents/skills/my-skill", ".github/skills/my-skill"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			paths, err := installer.ResolvePaths("my-skill", tc.platforms)
			require.NoError(t, err)
			assert.Equal(t, tc.wantPaths, paths)
		})
	}
}

func TestResolvePathsUnknownPlatform(t *testing.T) {
	_, err := installer.ResolvePaths("skill", []skill.Platform{"unknown"})
	require.Error(t, err)
}

func TestInstallDryRun(t *testing.T) {
	dir := t.TempDir()
	ins := installer.New(nil)
	lf := buildTestLockFile("my-skill", "1.0.0", "http://example.com/my-skill.zip", strings.Repeat("a", 64))

	result, err := ins.Install(context.Background(), lf, installer.Options{DryRun: true, WorkDir: dir, Admission: devAdm})
	require.NoError(t, err)
	assert.Equal(t, []string{"my-skill"}, result.Skipped)
	assert.Empty(t, result.Installed)
	entries, _ := os.ReadDir(dir)
	assert.Empty(t, entries)
}

func TestInstallFromHTTP(t *testing.T) {
	zipPath := buildTestZIP(t, map[string]string{
		"SKILL.md":   "# Test Skill",
		"skill.yaml": "name: test-skill\nversion: \"1.0.0\"\n",
	})
	zipData, err := os.ReadFile(zipPath)
	require.NoError(t, err)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(zipData)
	}))
	defer srv.Close()

	workDir := t.TempDir()
	ins := installer.New(cache.New(t.TempDir()))
	lf := lockfile.New()
	lf.Upsert(lockfile.SkillLock{
		Name:        "test-skill",
		Version:     "1.0.0",
		DownloadURL: srv.URL + "/test-skill-1.0.0.zip",
		SHA256:      fmt.Sprintf("%x", sha256.Sum256(zipData)),
		InstalledTo: []string{"skills/test-skill"},
	})

	result, err := ins.Install(context.Background(), lf, installer.Options{WorkDir: workDir, Concurrency: 1, Admission: devAdm})
	require.NoError(t, err)
	assert.Equal(t, []string{"test-skill"}, result.Installed)
	assert.FileExists(t, filepath.Join(workDir, "skills", "test-skill", "SKILL.md"))
}

func TestInstallSHA256Mismatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("fake content"))
	}))
	defer srv.Close()

	ins := installer.New(cache.New(t.TempDir()))
	lf := lockfile.New()
	lf.Upsert(lockfile.SkillLock{
		Name:        "skill",
		DownloadURL: srv.URL + "/skill.zip",
		SHA256:      strings.Repeat("b", 64),
		InstalledTo: []string{"skills/skill"},
	})

	_, err := ins.Install(context.Background(), lf, installer.Options{WorkDir: t.TempDir(), Concurrency: 1, Admission: devAdm})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "SHA256 mismatch")
}

var devAdm = &admission.DevBypass{Environment: "development"}

func TestInstallRefusesWithoutAdmission(t *testing.T) {
	ins := installer.New(cache.New(t.TempDir()))
	lf := buildTestLockFile("s", "1.0.0", "http://example.invalid/s.zip", strings.Repeat("a", 64))
	_, err := ins.Install(context.Background(), lf, installer.Options{WorkDir: t.TempDir()})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "admission is mandatory")
}

func TestInstallRefusesUnpinnedDigest(t *testing.T) {
	for _, bad := range []string{"", "abc123", strings.Repeat("A", 64), "sha256:" + strings.Repeat("a", 64)} {
		ins := installer.New(cache.New(t.TempDir()))
		lf := buildTestLockFile("s", "1.0.0", "http://example.invalid/s.zip", bad)
		_, err := ins.Install(context.Background(), lf, installer.Options{WorkDir: t.TempDir(), Admission: devAdm})
		require.Error(t, err, "digest %q", bad)
		assert.Contains(t, err.Error(), "digest pin")
	}
}
