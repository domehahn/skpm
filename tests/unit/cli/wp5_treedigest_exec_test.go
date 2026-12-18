package cli_test

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/domehahn/skpm/v2/internal/admission"
	"github.com/domehahn/skpm/v2/internal/lockfile"
	"github.com/domehahn/skpm/v2/internal/treedigest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTreeEnv is newAdmEnv with skgate binding the decision to the package's tree digest, as it does for skil evidence with
// subject.tree_digest.
func newTreeEnv(t *testing.T) (*admEnv, string) {
	t.Helper()
	e := newAdmEnv(t)
	data, err := os.ReadFile(e.zipPath)
	require.NoError(t, err)
	tree, err := treedigest.DigestArchive(e.zipPath, data, treedigest.DefaultLimits())
	require.NoError(t, err)
	payload := base64.StdEncoding.EncodeToString([]byte(`{"subject":{"digest":"sha256:` + e.sha + `","tree_digest":"` + tree + `"}}`))
	ev := `{"payloadType":"` + admission.EvidencePayloadType + `","payload":"` + payload + `","signatures":[{"keyid":"k","sig":"AA=="}]}`
	require.NoError(t, os.WriteFile(filepath.Join(e.evDir, e.sha+".json"), []byte(ev), 0o600))
	e.gate.TreeDigest = tree
	e.gate.Additive = true
	return e, tree
}

func TestInstallWritesLockV2WithVerifiedTreeDigest(t *testing.T) {
	e, tree := newTreeEnv(t)
	_, _, err := run(t, "install", "--environment", "staging")
	require.NoError(t, err)
	lf, err := lockfile.Read(filepath.Join(e.dir, "agent-skills.lock"))
	require.NoError(t, err)
	assert.Equal(t, 2, lf.Version)
	assert.Equal(t, tree, lf.Skills[0].TreeDigest)
	got, err := treedigest.DigestDirectory(filepath.Join(e.dir, "skills", "demo"), treedigest.DefaultLimits())
	require.NoError(t, err)
	assert.Equal(t, tree, got)
	assert.NoFileExists(t, filepath.Join(e.dir, "skills", "demo", ".skpm-installed.json"))

	// A second install against the v2 lockfile verifies against its tree_digest too.
	_, _, err = run(t, "install", "--environment", "staging")
	require.NoError(t, err)
}

func TestInstallRefusedWhenDecisionBindsAnotherTree(t *testing.T) {
	e, _ := newTreeEnv(t)
	other := "sha256:" + strings.Repeat("7", 64)
	payload := base64.StdEncoding.EncodeToString([]byte(`{"subject":{"digest":"sha256:` + e.sha + `","tree_digest":"` + other + `"}}`))
	ev := `{"payloadType":"` + admission.EvidencePayloadType + `","payload":"` + payload + `","signatures":[{"keyid":"k","sig":"AA=="}]}`
	require.NoError(t, os.WriteFile(filepath.Join(e.evDir, e.sha+".json"), []byte(ev), 0o600))
	e.gate.TreeDigest = other
	_, _, err := run(t, "install", "--environment", "staging")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "tree digest mismatch")
	assert.False(t, e.installed())
}

func TestRunRefusedInProductionAndOnInstalledSkill(t *testing.T) {
	e, _ := newTreeEnv(t)
	_, _, err := run(t, "install", "--environment", "staging")
	require.NoError(t, err)
	dest := filepath.Join(e.dir, "skills", "demo")
	require.NoError(t, os.WriteFile(filepath.Join(dest, "skill.yaml"), []byte("scripts:\n  hi: echo hi\n"), 0o644))

	_, _, err = run(t, "run", "hi", "--dir", dest)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "installed/admitted skill directory")

	_, _, err = run(t, "run", "hi", "--dir", filepath.Join(dest, "scripts"))
	require.Error(t, err, "a subdirectory of an installed skill is refused too")

	author := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(author, "skill.yaml"), []byte("scripts:\n  hi: echo hi\n"), 0o644))
	_, _, err = run(t, "run", "hi", "--dir", author, "--environment", "production")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "production")
	t.Setenv(admission.EnvEnvironment, "prod")
	_, _, err = run(t, "run", "hi", "--dir", author)
	require.Error(t, err, "SKPM_ENVIRONMENT=prod is production too")
	t.Setenv(admission.EnvEnvironment, "")
	_, _, err = run(t, "--dry-run", "run", "hi", "--dir", author)
	require.NoError(t, err, "authoring use outside production still works")
}

func TestExecHandsOffToSkrunProduction(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script stand-in for skrun")
	}
	e, tree := newTreeEnv(t)
	_, _, err := run(t, "install", "--environment", "staging")
	require.NoError(t, err)

	out := filepath.Join(t.TempDir(), "argv")
	fake := filepath.Join(t.TempDir(), "skrun")
	require.NoError(t, os.WriteFile(fake, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > '"+out+"'\n"), 0o755))
	authz := filepath.Join(t.TempDir(), "authz.json")
	require.NoError(t, os.WriteFile(authz, []byte("{}"), 0o600))

	_, _, err = run(t, "exec", "demo", "--authorization", authz, "--run-id", "run-1", "--skrun", fake, "--", "echo", "hi")
	require.NoError(t, err)
	argv, err := os.ReadFile(out)
	require.NoError(t, err)
	got := strings.Split(strings.TrimSpace(string(argv)), "\n")
	require.GreaterOrEqual(t, len(got), 4)
	assert.Equal(t, []string{"exec", "--production"}, got[:2])
	flag := func(name string) string {
		for i, a := range got {
			if a == name && i+1 < len(got) {
				return got[i+1]
			}
		}
		return ""
	}
	assert.Equal(t, filepath.Join(e.dir, "skills", "demo"), flag("--artifact-dir"))
	assert.True(t, strings.HasSuffix(flag("--package"), ".zip"), flag("--package"))
	assert.Equal(t, authz, flag("--authorization"))
	assert.Equal(t, "run-1", flag("--run-id"))
	assert.Equal(t, "staging", flag("--environment"))
	assert.Equal(t, e.gate.URL, flag("--skgate-url"))
	assert.Equal(t, []string{"--", "echo", "hi"}, got[len(got)-3:])
	_ = tree

	// Drift: one byte changed in the installed tree -> no hand-off.
	p := filepath.Join(e.dir, "skills", "demo", "SKILL.md")
	b, _ := os.ReadFile(p)
	b[0] ^= 1
	require.NoError(t, os.WriteFile(p, b, 0o644))
	require.NoError(t, os.Remove(out))
	_, _, err = run(t, "exec", "demo", "--authorization", authz, "--run-id", "run-1", "--skrun", fake, "--", "echo", "hi")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "drifted")
	assert.NoFileExists(t, out, "skrun was not invoked")
}

func TestExecRefusesALockWithoutTreeDigestAndBypassedInstalls(t *testing.T) {
	newAdmEnv(t) // archive-bound decision: no tree digest recorded
	_, _, err := run(t, "install", "--environment", "staging")
	require.NoError(t, err)
	_, _, err = run(t, "exec", "demo", "--authorization", "a", "--run-id", "r", "--skrun", "/bin/false", "--", "x")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "tree_digest")
}
