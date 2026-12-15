//go:build integration

package integration

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skpm/v2/internal/admission"
	"github.com/domehahn/skpm/v2/internal/cli"
	"github.com/domehahn/skpm/v2/internal/lockfile"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// findSkgate locates a sibling skgate checkout that implements Decision Contract v1 (branch fix/adp-e07-evidence-identity-contract).
func findSkgate(t *testing.T) string {
	t.Helper()
	candidates := []string{os.Getenv("SKGATE_DIR"), "../../../skgate-wt", "../../../skgate"}
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if _, err := os.Stat(filepath.Join(c, "docs", "DECISION_CONTRACT.md")); err == nil {
			if _, err := os.Stat(filepath.Join(c, "internal", "contract", "contract.go")); err == nil {
				abs, _ := filepath.Abs(c)
				return abs
			}
		}
	}
	t.Skip("SKIPPED: no sibling skgate checkout with Decision Contract v1 (set SKGATE_DIR to the fix/adp-e07-evidence-identity-contract checkout); real-binary admission e2e not run")
	return ""
}

type realSkgate struct {
	url, token, pubFile, tokenFile string
}

func startSkgate(t *testing.T, evPub ed25519.PublicKey) *realSkgate {
	dir := findSkgate(t)
	work := t.TempDir()
	bin := filepath.Join(work, "skgate")
	build := exec.Command("go", "build", "-o", bin, "./cmd/skgate")
	build.Dir = dir
	if out, err := build.CombinedOutput(); err != nil {
		t.Skipf("SKIPPED: cannot build skgate from %s: %v\n%s", dir, err, out)
	}
	priv, pub := filepath.Join(work, "decision.key"), filepath.Join(work, "decision.pub")
	out, err := exec.Command(bin, "keygen", "--out", priv, "--pub-out", pub).CombinedOutput()
	require.NoError(t, err, string(out))

	// Policy: the shipped production example with our evidence key as the only trusted signer.
	raw, err := os.ReadFile(filepath.Join(dir, "examples", "production-policy.json"))
	require.NoError(t, err)
	var pol map[string]any
	require.NoError(t, json.Unmarshal(raw, &pol))
	der, _ := x509.MarshalPKIXPublicKey(evPub)
	sum := sha256.Sum256(evPub)
	pol["signatures"].(map[string]any)["trusted_keys"] = []map[string]string{{
		"id": "sha256:" + hex.EncodeToString(sum[:]), "algorithm": "ed25519",
		"public_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
	}}
	polFile := filepath.Join(work, "policy.json")
	pb, _ := json.Marshal(pol)
	require.NoError(t, os.WriteFile(polFile, pb, 0o600))

	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := l.Addr().String()
	_ = l.Close()
	token := "e2e-token-0123456789abcdef"
	srv := exec.Command(bin, "serve", "--policy", polFile, "--addr", addr, "--data-dir", filepath.Join(work, "data"), "--production", "--decision-key-file", priv)
	srv.Env = append(os.Environ(), "SKGATE_API_TOKEN="+token)
	var logs bytes.Buffer
	srv.Stdout, srv.Stderr = &logs, &logs
	require.NoError(t, srv.Start())
	t.Cleanup(func() { _ = srv.Process.Kill(); _, _ = srv.Process.Wait() })
	up := false
	for i := 0; i < 100 && !up; i++ {
		if resp, err := http.Get("http://" + addr + "/healthz"); err == nil {
			resp.Body.Close()
			up = true
		} else {
			time.Sleep(100 * time.Millisecond)
		}
	}
	require.True(t, up, "skgate did not start: %s", logs.String())
	tokenFile := filepath.Join(work, "token")
	require.NoError(t, os.WriteFile(tokenFile, []byte(token), 0o600))
	return &realSkgate{url: "http://" + addr, token: token, pubFile: pub, tokenFile: tokenFile}
}

func signEvidence(t *testing.T, priv ed25519.PrivateKey, pub ed25519.PublicKey, digest string, tamper bool) []byte {
	now := time.Now().UTC().Truncate(time.Second)
	ev := map[string]any{
		"schema_version": "1.0", "provider": "skil", "provider_version": "0.6.0",
		"subject":      map[string]any{"digest": digest, "artifact_type": "compiled-skill"},
		"scan":         map[string]any{"status": "PASS", "verdict": "CLEAR", "critical_count": 0, "high_count": 0, "medium_count": 0, "low_count": 0},
		"verification": map[string]any{"declared_vs_observed_match": true, "mismatches": []string{}},
		"assurance":    map[string]any{"closure_state": "SAFE", "completeness_classification": "FULL", "completion_ratio": 1},
		"capabilities": []string{"filesystem_read"},
		"risk":         map[string]any{"trust_score": 0, "trust_level": "UNVERIFIED"},
		"complete":     true, "issued_at": now.Format(time.RFC3339), "expires_at": now.Add(24 * time.Hour).Format(time.RFC3339),
		"evidence_digest": "sha256:" + strings.Repeat("e", 64),
	}
	payload, _ := json.Marshal(ev)
	pae := []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(admission.EvidencePayloadType), admission.EvidencePayloadType, len(payload), payload))
	sig := ed25519.Sign(priv, pae)
	if tamper {
		sig[0] ^= 0xff
	}
	sum := sha256.Sum256(pub)
	env := map[string]any{"payloadType": admission.EvidencePayloadType, "payload": base64.StdEncoding.EncodeToString(payload),
		"signatures": []map[string]string{{"keyid": "sha256:" + hex.EncodeToString(sum[:]), "sig": base64.StdEncoding.EncodeToString(sig)}}}
	b, _ := json.Marshal(env)
	return b
}

func runCLI(t *testing.T, args ...string) error {
	cmd := cli.NewRootCmd()
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs(args)
	return cmd.Execute()
}

// TestRealSkgateAdmission runs the real skgate binary (Decision Contract v1) against skpm install: signed evidence -> signed ALLOW ->
// install; tampered evidence -> refusal; revocation -> the cached package is refused and purged.
func TestRealSkgateAdmission(t *testing.T) {
	evPub, evPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	sg := startSkgate(t, evPub)

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range map[string]string{"SKILL.md": "# demo", "skill.yaml": "name: demo\nversion: \"1.0.0\"\n"} {
		w, _ := zw.Create(name)
		_, _ = w.Write([]byte(body))
	}
	require.NoError(t, zw.Close())
	sum := sha256.Sum256(buf.Bytes())
	sha := hex.EncodeToString(sum[:])
	zipPath := filepath.Join(t.TempDir(), "demo-1.0.0.zip")
	require.NoError(t, os.WriteFile(zipPath, buf.Bytes(), 0o644))

	project, cacheDir, evDir := t.TempDir(), t.TempDir(), t.TempDir()
	t.Chdir(project)
	lf := lockfile.New()
	lf.Upsert(lockfile.SkillLock{Name: "demo", Version: "1.0.0", Source: "local", DownloadURL: zipPath, SHA256: sha, InstalledTo: []string{"skills/demo"}})
	require.NoError(t, lf.Write(filepath.Join(project, "agent-skills.lock")))
	t.Setenv("HOME", t.TempDir())
	t.Setenv("SKPM_CACHE_DIR", cacheDir)
	t.Setenv(admission.EnvURL, sg.url)
	t.Setenv(admission.EnvTokenFile, sg.tokenFile)
	t.Setenv(admission.EnvTrustedKeys, sg.pubFile)
	t.Setenv(admission.EnvEvidenceDir, evDir)
	t.Setenv(admission.EvidenceDirOptIn, "1")
	t.Setenv(admission.EnvEnvironment, "")
	_ = os.Unsetenv(admission.EnvEnforceLegacy)
	installed := func() bool {
		_, err := os.Stat(filepath.Join(project, "skills", "demo", "SKILL.md"))
		return err == nil
	}

	// 1. tampered evidence: skgate DENYs, skpm refuses
	require.NoError(t, os.WriteFile(filepath.Join(evDir, sha+".json"), signEvidence(t, evPriv, evPub, "sha256:"+sha, true), 0o600))
	err = runCLI(t, "install", "--environment", "staging")
	require.Error(t, err)
	t.Logf("tampered evidence: %v", err)
	assert.False(t, installed())

	// 2. wrong token: refused
	good := signEvidence(t, evPriv, evPub, "sha256:"+sha, false)
	require.NoError(t, os.WriteFile(filepath.Join(evDir, sha+".json"), good, 0o600))
	badTok := filepath.Join(t.TempDir(), "tok")
	require.NoError(t, os.WriteFile(badTok, []byte("not-the-token-not-the-token"), 0o600))
	t.Setenv(admission.EnvTokenFile, badTok)
	err = runCLI(t, "install", "--environment", "staging")
	require.Error(t, err)
	t.Logf("wrong token: %v", err)
	assert.False(t, installed())
	t.Setenv(admission.EnvTokenFile, sg.tokenFile)

	// 3. wrong trusted key: the (valid) signed decision does not verify
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	wrongKeys := filepath.Join(t.TempDir(), "other.pub")
	require.NoError(t, os.WriteFile(wrongKeys, []byte(hex.EncodeToString(otherPub)+"\n"), 0o600))
	t.Setenv(admission.EnvTrustedKeys, wrongKeys)
	err = runCLI(t, "install", "--environment", "staging")
	require.Error(t, err)
	t.Logf("wrong trusted key: %v", err)
	assert.False(t, installed())
	t.Setenv(admission.EnvTrustedKeys, sg.pubFile)

	// 4. environment mismatch: skgate has no policy for "staging" -> not ALLOW
	err = runCLI(t, "install", "--environment", "staging")
	require.Error(t, err)
	t.Logf("environment mismatch: %v", err)
	assert.False(t, installed())

	// 5. valid signed evidence: real signed ALLOW decision, installed
	require.NoError(t, runCLI(t, "install", "--environment", "staging"))
	require.True(t, installed(), "real skgate ALLOW must install")
	require.FileExists(t, filepath.Join(cacheDir, sha+".zip"))

	// 6. revoke the artifact in skgate; the cached package must be refused and purged
	req, _ := http.NewRequest("POST", sg.url+"/api/v1/revocations", strings.NewReader(`{"digest":"sha256:`+sha+`","environment":"staging","reason":"e2e"}`))
	req.Header.Set("Authorization", "Bearer "+sg.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, 201, resp.StatusCode)
	require.NoError(t, os.RemoveAll(filepath.Join(project, "skills")))
	err = runCLI(t, "install", "--environment", "staging")
	require.Error(t, err)
	t.Logf("revoked: %v", err)
	assert.False(t, installed())
}
