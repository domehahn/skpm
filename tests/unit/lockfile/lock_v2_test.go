package lockfile_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/domehahn/skpm/v2/internal/lockfile"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const td = "sha256:0dc5d8a2fb332ca98a49a9d5ec09d1bf0c87a6e85a9c9ebac74e35ffdb6f45c8"

func entry(name, tree string) lockfile.SkillLock {
	return lockfile.SkillLock{Name: name, Version: "1.0.0", Source: "s", SHA256: strings.Repeat("a", 64), TreeDigest: tree}
}

func TestLockV2WhenEveryEntryHasATreeDigest(t *testing.T) {
	p := filepath.Join(t.TempDir(), "agent-skills.lock")
	lf := lockfile.New()
	lf.Upsert(entry("a", td))
	lf.Upsert(entry("b", td))
	require.NoError(t, lf.Write(p))
	data, _ := os.ReadFile(p)
	assert.Contains(t, string(data), "version: 2")
	assert.Contains(t, string(data), "tree_digest: "+td)
	back, err := lockfile.Read(p)
	require.NoError(t, err)
	assert.Equal(t, 2, back.Version)
	assert.Equal(t, td, back.Skills[0].TreeDigest)
}

func TestLockWithoutTreeDigestsStaysV1(t *testing.T) {
	p := filepath.Join(t.TempDir(), "agent-skills.lock")
	lf := lockfile.New()
	lf.Upsert(entry("a", ""))
	require.NoError(t, lf.Write(p))
	data, _ := os.ReadFile(p)
	assert.Contains(t, string(data), "version: 1")
	assert.NotContains(t, string(data), "tree_digest")
}

func TestMixedLockIsNeverWrittenAsAPartialV2(t *testing.T) {
	p := filepath.Join(t.TempDir(), "agent-skills.lock")
	lf := lockfile.New()
	lf.Upsert(entry("a", td))
	lf.Upsert(entry("b", ""))
	require.NoError(t, lf.Write(p))
	back, err := lockfile.Read(p)
	require.NoError(t, err)
	assert.Equal(t, 1, back.Version)
	for _, s := range back.Skills {
		assert.Empty(t, s.TreeDigest)
	}
}

func TestReadRefusesInvalidTreeDigestsAndUnknownVersions(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"v2 entry without tree_digest": "version: 2\nskills:\n  - name: a\n    version: 1.0.0\n    source: s\n    sha256: " + strings.Repeat("a", 64) + "\n",
		"uppercase tree_digest in v1":  "version: 1\nskills:\n  - name: a\n    version: 1.0.0\n    source: s\n    sha256: " + strings.Repeat("a", 64) + "\n    tree_digest: sha256:" + strings.Repeat("A", 64) + "\n",
		"no prefix":                    "version: 2\nskills:\n  - name: a\n    version: 1.0.0\n    source: s\n    sha256: " + strings.Repeat("a", 64) + "\n    tree_digest: " + strings.Repeat("a", 64) + "\n",
		"version 3":                    "version: 3\nskills: []\n",
	} {
		p := filepath.Join(dir, strings.ReplaceAll(name, " ", "_"))
		require.NoError(t, os.WriteFile(p, []byte(body), 0o644))
		_, err := lockfile.Read(p)
		require.Error(t, err, name)
	}
}
