package cli_test

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/domehahn/skpm/v2/internal/admission"
	"github.com/domehahn/skpm/v2/internal/cli"
	"github.com/domehahn/skpm/v2/internal/lockfile"
	"github.com/domehahn/skpm/v2/tests/testutil/fakegate"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type admEnv struct {
	gate     *fakegate.Gate
	dir      string
	zipPath  string
	sha      string
	cacheDir string
	evDir    string
}

// newAdmEnv sets up a project dir with a one-skill lockfile (local source), a signed-evidence file, and a fake skgate.
func newAdmEnv(t *testing.T) *admEnv {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir)
	e := &admEnv{gate: fakegate.New(t), dir: dir, cacheDir: t.TempDir(), evDir: t.TempDir()}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range map[string]string{"SKILL.md": "# demo", "skill.yaml": "name: demo\nversion: \"1.0.0\"\ncompatible_with: [all]\n"} {
		w, err := zw.Create(name)
		require.NoError(t, err)
		_, _ = w.Write([]byte(body))
	}
	require.NoError(t, zw.Close())
	sum := sha256.Sum256(buf.Bytes())
	e.sha = hex.EncodeToString(sum[:])
	e.zipPath = filepath.Join(t.TempDir(), "demo-1.0.0.zip")
	require.NoError(t, os.WriteFile(e.zipPath, buf.Bytes(), 0o644))

	ev := `{"payloadType":"` + admission.EvidencePayloadType + `","payload":"e30=","signatures":[{"keyid":"k","sig":"AA=="}]}`
	require.NoError(t, os.WriteFile(filepath.Join(e.evDir, e.sha+".json"), []byte(ev), 0o600))

	lf := lockfile.New()
	lf.Upsert(lockfile.SkillLock{Name: "demo", Version: "1.0.0", Source: "local", DownloadURL: e.zipPath, SHA256: e.sha, InstalledTo: []string{"skills/demo"}})
	require.NoError(t, lf.Write(filepath.Join(dir, "agent-skills.lock")))

	t.Setenv("SKPM_CACHE_DIR", e.cacheDir)
	t.Setenv("HOME", t.TempDir())
	t.Setenv(admission.EnvURL, e.gate.URL)
	t.Setenv(admission.EnvTokenFile, e.gate.TokenFile(t))
	t.Setenv(admission.EnvTrustedKeys, e.gate.KeysFile(t))
	t.Setenv(admission.EnvEvidenceDir, e.evDir)
	t.Setenv(admission.EvidenceDirOptIn, "1")
	t.Setenv(admission.EnvToken, "")
	t.Setenv(admission.EnvEnvironment, "")
	t.Setenv(admission.EnvEnforceLegacy, "")
	_ = os.Unsetenv(admission.EnvEnforceLegacy)
	return e
}

func run(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	var out, errb bytes.Buffer
	cmd := cli.NewRootCmd()
	cmd.SetOut(&out)
	cmd.SetErr(&errb)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), errb.String(), err
}

func (e *admEnv) installed() bool {
	_, err := os.Stat(filepath.Join(e.dir, "skills", "demo", "SKILL.md"))
	return err == nil
}

func requireAdmissionError(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	var ae *cli.AdmissionError
	require.ErrorAs(t, err, &ae, "expected an AdmissionError (exit 3), got %T: %v", err, err)
}

func TestInstallAdmitted(t *testing.T) {
	e := newAdmEnv(t)
	_, _, err := run(t, "install", "--environment", "staging")
	require.NoError(t, err)
	assert.True(t, e.installed())
	// The install marker lives outside the installed tree (it used to be written into it, which changed the tree digest).
	_, err = os.Stat(filepath.Join(e.dir, "skills", "demo", ".skpm-installed.json"))
	require.True(t, os.IsNotExist(err), "no marker inside the installed tree")
	id, err := os.ReadFile(filepath.Join(e.dir, ".skpm", "installed", "demo.json"))
	require.NoError(t, err)
	assert.Contains(t, string(id), `"admission_decision_id": "dec-1"`)
	assert.Equal(t, "Bearer "+e.gate.Token, e.gate.Requests[0].Auth)
}

func TestInstallWithoutAdmissionConfigurationFailsClosed(t *testing.T) {
	for name, unset := range map[string]string{
		"no url":    admission.EnvURL,
		"no token":  admission.EnvTokenFile,
		"no keys":   admission.EnvTrustedKeys,
		"no ev dir": admission.EnvEvidenceDir,
	} {
		e := newAdmEnv(t)
		t.Setenv(unset, "")
		_, _, err := run(t, "install") // development environment, no flags: still enforced
		requireAdmissionError(t, err)
		assert.False(t, e.installed(), name)
	}
}

func TestInstallLegacyNonEnforcingSettingIsRejected(t *testing.T) {
	e := newAdmEnv(t)
	t.Setenv(admission.EnvEnforceLegacy, "false")
	_, _, err := run(t, "install")
	requireAdmissionError(t, err)
	assert.False(t, e.installed())
}

func TestInstallRefusals(t *testing.T) {
	cases := map[string]func(g *fakegate.Gate){
		"deny":              func(g *fakegate.Gate) { g.OuterDecision = "DENY" },
		"review required":   func(g *fakegate.Gate) { g.OuterDecision = "REVIEW_REQUIRED" },
		"reassess required": func(g *fakegate.Gate) { g.OuterDecision = "REASSESS_REQUIRED" },
		"unknown decision":  func(g *fakegate.Gate) { g.OuterDecision = "WHATEVER" },
		"unsigned":          func(g *fakegate.Gate) { g.OmitSigned = true },
		"http 500": func(g *fakegate.Gate) {
			g.EvaluateHook = func(w http.ResponseWriter) bool { w.WriteHeader(500); return true }
		},
		"invalid json": func(g *fakegate.Gate) {
			g.EvaluateHook = func(w http.ResponseWriter) bool { _, _ = w.Write([]byte("{")); return true }
		},
		"revoked": func(g *fakegate.Gate) { g.StatusKind = "revoked" },
		"wrong digest": func(g *fakegate.Gate) {
			g.Payload = func(p map[string]any) { p["artifact_digest"] = "sha256:" + string(bytes.Repeat([]byte("f"), 64)) }
		},
	}
	for name, mut := range cases {
		e := newAdmEnv(t)
		mut(e.gate)
		_, _, err := run(t, "install", "--environment", "staging")
		requireAdmissionError(t, err)
		assert.False(t, e.installed(), name)
	}
}

func TestInstallMissingEvidenceFailsClosed(t *testing.T) {
	e := newAdmEnv(t)
	require.NoError(t, os.Remove(filepath.Join(e.evDir, e.sha+".json")))
	_, _, err := run(t, "install", "--environment", "staging")
	requireAdmissionError(t, err)
	assert.False(t, e.installed())
	assert.Equal(t, 0, e.gate.Count())
}

func TestCIUsesTheSameGate(t *testing.T) {
	e := newAdmEnv(t)
	// ci --production is a production environment: the manual evidence directory is refused there, before any network call.
	_, _, err := run(t, "ci", "--production")
	requireAdmissionError(t, err)
	assert.Contains(t, err.Error(), "refused in production")
	assert.False(t, e.installed())
	assert.Equal(t, 0, e.gate.Count())
}

func TestCachedPackageIsRevalidatedAndRevokedIsPurged(t *testing.T) {
	e := newAdmEnv(t)
	_, _, err := run(t, "install", "--environment", "staging")
	require.NoError(t, err)
	cached := filepath.Join(e.cacheDir, e.sha+".zip")
	require.FileExists(t, cached)

	// A cache hit still goes through admission (status re-check): the package is served from the cache only when admitted again.
	require.NoError(t, os.RemoveAll(filepath.Join(e.dir, "skills")))
	before := e.gate.Count()
	out, _, err := run(t, "install", "--environment", "staging")
	require.NoError(t, err)
	assert.Contains(t, out, "from cache")
	assert.Equal(t, before+1, e.gate.Count())

	// Once revoked, the cached copy is refused and purged.
	require.NoError(t, os.RemoveAll(filepath.Join(e.dir, "skills")))
	e.gate.StatusKind = "revoked"
	_, _, err = run(t, "install", "--environment", "staging")
	requireAdmissionError(t, err)
	assert.False(t, e.installed())
	assert.NoFileExists(t, cached)
}

func TestCachedPackageWithDifferentDigestIsNeverServed(t *testing.T) {
	e := newAdmEnv(t)
	_, _, err := run(t, "install", "--environment", "staging")
	require.NoError(t, err)
	cached := filepath.Join(e.cacheDir, e.sha+".zip")
	require.NoError(t, os.WriteFile(cached, []byte("tampered"), 0o644))
	require.NoError(t, os.RemoveAll(filepath.Join(e.dir, "skills")))
	// Corrupted cache entry is purged and the pinned bytes are re-fetched and re-verified.
	_, _, err = run(t, "install", "--environment", "staging")
	require.NoError(t, err)
	got, _ := os.ReadFile(cached)
	sum := sha256.Sum256(got)
	assert.Equal(t, e.sha, hex.EncodeToString(sum[:]))
}

func TestLockfileWithoutDigestIsRefused(t *testing.T) {
	e := newAdmEnv(t)
	lf := lockfile.New()
	lf.Upsert(lockfile.SkillLock{Name: "demo", Version: "1.0.0", Source: "local", DownloadURL: e.zipPath, InstalledTo: []string{"skills/demo"}})
	require.NoError(t, lf.Write(filepath.Join(e.dir, "agent-skills.lock")))
	_, _, err := run(t, "install", "--environment", "staging")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "digest pin")
	assert.False(t, e.installed())
	assert.Equal(t, 0, e.gate.Count())
}

func TestDevBypass(t *testing.T) {
	t.Run("refused for production flag", func(t *testing.T) {
		e := newAdmEnv(t)
		_, _, err := run(t, "install", "--dev-skip-admission", "--environment", "production")
		requireAdmissionError(t, err)
		assert.False(t, e.installed())
	})
	t.Run("refused when SKPM_ENVIRONMENT is production", func(t *testing.T) {
		e := newAdmEnv(t)
		t.Setenv(admission.EnvEnvironment, "production")
		_, _, err := run(t, "install", "--dev-skip-admission")
		requireAdmissionError(t, err)
		assert.False(t, e.installed())
	})
	t.Run("ci --production refuses it", func(t *testing.T) {
		e := newAdmEnv(t)
		_, _, err := run(t, "ci", "--production", "--dev-skip-admission")
		requireAdmissionError(t, err)
		assert.False(t, e.installed())
	})
	t.Run("development: allowed, loud, skgate untouched", func(t *testing.T) {
		e := newAdmEnv(t)
		t.Setenv(admission.EnvURL, "")
		_, stderr, err := run(t, "install", "--dev-skip-admission")
		require.NoError(t, err)
		assert.True(t, e.installed())
		assert.Contains(t, stderr, "WARNING: admission bypassed")
		assert.Equal(t, 0, e.gate.Count())
	})
}

func TestAddAndImportAndUnpackAreGated(t *testing.T) {
	e := newAdmEnv(t)
	require.NoError(t, os.Remove(filepath.Join(e.dir, "agent-skills.lock")))

	// local directory and git ref sources have no digest or evidence: refused without the explicit bypass
	_, _, err := run(t, "add", "./some-dir")
	requireAdmissionError(t, err)
	_, _, err = run(t, "add", "demo", "--source", "x", "--ref", "main")
	requireAdmissionError(t, err)

	// bundles carry no per-skill evidence
	_, _, err = run(t, "unpack", filepath.Join(e.dir, "nonexistent.tar.gz"))
	requireAdmissionError(t, err)

	// import: evidence-less ZIP is refused, nothing is extracted
	require.NoError(t, os.Remove(filepath.Join(e.evDir, e.sha+".json")))
	_, _, err = run(t, "import", e.zipPath, "--platform", "all", "--environment", "staging")
	requireAdmissionError(t, err)
	assert.NoDirExists(t, filepath.Join(e.dir, ".agents"))

	// with delivered evidence and an ALLOW it is imported
	ev := `{"payloadType":"` + admission.EvidencePayloadType + `","payload":"e30=","signatures":[{"keyid":"k","sig":"AA=="}]}`
	require.NoError(t, os.WriteFile(filepath.Join(e.evDir, e.sha+".json"), []byte(ev), 0o600))
	e.gate.OuterDecision = "DENY"
	_, _, err = run(t, "import", e.zipPath, "--platform", "all", "--environment", "staging")
	requireAdmissionError(t, err)
	e.gate.OuterDecision = ""
	_, _, err = run(t, "import", e.zipPath, "--platform", "all", "--environment", "staging")
	require.NoError(t, err)
}

func TestAddFromRegistryIsGatedBeforeExtractionAndPinning(t *testing.T) {
	e := newAdmEnv(t)
	require.NoError(t, os.Remove(filepath.Join(e.dir, "agent-skills.lock")))
	reg := t.TempDir()
	dir := filepath.Join(reg, "demo", "1.0.0")
	require.NoError(t, os.MkdirAll(dir, 0o755))
	data, err := os.ReadFile(e.zipPath)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "demo-1.0.0.zip"), data, 0o644))

	e.gate.OuterDecision = "DENY"
	_, _, err = run(t, "add", "demo@1.0.0", "--source", reg, "--environment", "staging")
	requireAdmissionError(t, err)
	assert.NoFileExists(t, filepath.Join(e.dir, "agent-skills.lock"), "a refused package is not pinned")
	assert.NoDirExists(t, filepath.Join(e.dir, ".agents"))

	e.gate.OuterDecision = ""
	_, _, err = run(t, "add", "demo@1.0.0", "--source", reg, "--environment", "staging")
	require.NoError(t, err)
	lf, err := lockfile.Read(filepath.Join(e.dir, "agent-skills.lock"))
	require.NoError(t, err)
	assert.Equal(t, e.sha, lf.Skills[0].SHA256)
	require.NotEmpty(t, lf.Skills[0].InstalledTo)
	assert.FileExists(t, filepath.Join(e.dir, lf.Skills[0].InstalledTo[0], "SKILL.md"))
}

func TestErrorTypesMapping(t *testing.T) {
	usrErr := &cli.UserError{Message: "user issue"}
	assert.Equal(t, "user issue", usrErr.Error())

	intErr := &cli.InternalError{Message: "internal issue"}
	assert.Equal(t, "internal issue", intErr.Error())

	admErr := &cli.AdmissionError{Message: "admission issue"}
	assert.Equal(t, "admission issue", admErr.Error())

	frzErr := &cli.FrozenLockfileError{Message: "frozen issue"}
	assert.Equal(t, "frozen issue", frzErr.Error())

	ingErr := &cli.IntegrityError{Message: "integrity issue"}
	assert.Equal(t, "integrity issue", ingErr.Error())
}
