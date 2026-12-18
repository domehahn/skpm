//go:build e2e

package integration

// Real end-to-end test of the production evidence path, no mocks and no hand-made evidence:
//
//	skil (built from the PR branch)  : package build/sign, provenance, eval, `skil evidence emit`  -> signed SecurityEvidenceV1
//	SkillForge (built from the PR branch, SQLite in a temp dir, authentication on) : publish with provenance, accept evidence, consumer role
//	skgate (built from main, --production, real signed decisions)
//	skpm (this checkout, in-process)  : `skpm install --environment production` fetches the evidence from SkillForge by digest,
//	                                    verifies it locally, forwards it to skgate, verifies the signed decision, then installs.
//
// Requires (otherwise the test is skipped, never failed):
//
//	SKPM_E2E_SKILLFORGE_DIR  the skill-registry module directory of SkillForge (branch fix/server-verified-status)
//	SKGATE_DIR               a skgate checkout with Decision Contract v1
//	SKPM_E2E_SKIL            path of the skil binary (built from skil feat/evidence-pipeline)
//	SKPM_E2E_EVALSTUB        stand-in agent adapter for `skil eval --runtime isolated` (see the mkskill script)
//	SKPM_E2E_MKSKILL         the shell script that drives skil (build, sign, provenance, eval, evidence emit)
//
// Run: go test -tags e2e ./tests/integration/ -run TestForgeEvidenceEndToEnd -v

import (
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
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/domehahn/skpm/v2/internal/admission"
	"github.com/domehahn/skpm/v2/internal/cli"
	"github.com/domehahn/skpm/v2/internal/lockfile"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type feEnv struct{ forgeDir, skgateDir, skil, evalStub, mkskill string }

func feLoadEnv(t *testing.T) feEnv {
	t.Helper()
	e := feEnv{os.Getenv("SKPM_E2E_SKILLFORGE_DIR"), os.Getenv("SKGATE_DIR"), os.Getenv("SKPM_E2E_SKIL"), os.Getenv("SKPM_E2E_EVALSTUB"), os.Getenv("SKPM_E2E_MKSKILL")}
	for name, v := range map[string]string{"SKPM_E2E_SKILLFORGE_DIR": e.forgeDir, "SKGATE_DIR": e.skgateDir, "SKPM_E2E_SKIL": e.skil, "SKPM_E2E_EVALSTUB": e.evalStub, "SKPM_E2E_MKSKILL": e.mkskill} {
		if v == "" {
			t.Skipf("SKIPPED: %s is not set; real SkillForge/skil/skgate e2e not run", name)
		}
	}
	return e
}

func feRun(t *testing.T, dir string, env []string, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s %v\n%s", name, args, out)
	return string(out)
}

func feFreeAddr(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer l.Close()
	return l.Addr().String()
}

func feWaitHTTP(t *testing.T, url string, logs *bytes.Buffer) {
	for i := 0; i < 150; i++ {
		if resp, err := http.Get(url); err == nil {
			resp.Body.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("%s did not come up:\n%s", url, logs.String())
}

// ---- SkillForge ----

type feForge struct {
	url, db string
	tokens  map[string]string
}

func (f *feForge) do(t *testing.T, user, method, path string, body []byte, headers map[string]string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, f.url+path, bytes.NewReader(body))
	require.NoError(t, err)
	if tok := f.tokens[user]; tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

func (f *feForge) must(t *testing.T, want int, user, method, path string, body []byte, headers map[string]string) []byte {
	t.Helper()
	code, out := f.do(t, user, method, path, body, headers)
	require.Equal(t, want, code, "%s %s as %s: %s", method, path, user, out)
	return out
}

func feStartForge(t *testing.T, e feEnv) *feForge {
	t.Helper()
	work := t.TempDir()
	bin := filepath.Join(work, "skill-registry")
	if out, err := exec.Command("go", "-C", e.forgeDir, "build", "-o", bin, "./cmd/skill-registry").CombinedOutput(); err != nil {
		t.Skipf("SKIPPED: cannot build SkillForge from %s: %v\n%s", e.forgeDir, err, out)
	}
	db := filepath.Join(work, "registry.db")
	users := map[string]string{"admin": "admin", "pub": "user", "prom": "user", "cons": "user", "eve": "user"}
	for name, role := range users {
		feRun(t, work, nil, bin, "admin", "create-user", "--username", name, "--password", "Passw0rd-"+name+"!", "--role", role,
			"--email", name+"@example.test", "--email-verified", "--bcrypt-cost", "4", "--db", db)
	}
	addr := feFreeAddr(t)
	cfg := filepath.Join(work, "config.yaml")
	require.NoError(t, os.WriteFile(cfg, []byte("server:\n  addr: \""+addr+"\"\nauth:\n  enabled: true\n  bcrypt_cost: 4\n"), 0o600))
	srv := exec.Command(bin, "-config", cfg)
	srv.Dir = work
	srv.Env = append(os.Environ(), "SKILL_REGISTRY_DB_PATH="+db, "SKILL_REGISTRY_DATA_DIR="+filepath.Join(work, "data"))
	var logs bytes.Buffer
	srv.Stdout, srv.Stderr = &logs, &logs
	require.NoError(t, srv.Start())
	t.Cleanup(func() { _ = srv.Process.Kill(); _, _ = srv.Process.Wait() })
	f := &feForge{url: "http://" + addr, db: db, tokens: map[string]string{}}
	feWaitHTTP(t, f.url+"/healthz", &logs)
	for name := range users {
		b, _ := json.Marshal(map[string]string{"username": name, "password": "Passw0rd-" + name + "!"})
		code, out := f.do(t, "", "POST", "/api/v1/auth/login", b, map[string]string{"Content-Type": "application/json"})
		require.Equal(t, 200, code, string(out))
		var r struct {
			Token string `json:"token"`
		}
		require.NoError(t, json.Unmarshal(out, &r))
		f.tokens[name] = r.Token
	}
	return f
}

// ---- skgate ----

type feGate struct{ url, pubFile, tokenFile, bundle, roots string }

// feBundle writes a root-signed skgate trust registry (genesis: version 1) trusting the given evidence keys (base64 raw Ed25519 public keys), and the
// pinned root key file. Production takes its trusted keys only from such a registry, in skgate and in skpm.
func feBundle(t *testing.T, dir string, evPubB64 ...string) (bundle, roots string) {
	t.Helper()
	rpub, rpriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	var tk []map[string]string
	for _, b := range evPubB64 {
		raw, err := base64.StdEncoding.DecodeString(b)
		require.NoError(t, err)
		der, _ := x509.MarshalPKIXPublicKey(ed25519.PublicKey(raw))
		sum := sha256.Sum256(raw)
		tk = append(tk, map[string]string{"id": "sha256:" + hex.EncodeToString(sum[:]), "purpose": "evidence-provider", "algorithm": "ed25519",
			"public_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))})
	}
	now := time.Now()
	payload, _ := json.Marshal(map[string]any{"schema_version": "skgate.trust-registry/v1", "version": 1, "previous_digest": "",
		"issued_at": now.Add(-time.Hour).UTC().Format(time.RFC3339), "expires_at": now.Add(24 * time.Hour).UTC().Format(time.RFC3339), "trusted_keys": tk})
	pt := "application/vnd.skgate.trust-registry.v1+json"
	sig := ed25519.Sign(rpriv, []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(pt), pt, len(payload), payload)))
	env, _ := json.Marshal(map[string]any{"payloadType": pt, "payload": base64.StdEncoding.EncodeToString(payload),
		"signatures": []map[string]string{{"keyid": "root", "sig": base64.StdEncoding.EncodeToString(sig)}}})
	bundle, roots = filepath.Join(dir, "trust-bundle.json"), filepath.Join(dir, "trust-roots")
	require.NoError(t, os.WriteFile(bundle, env, 0o600))
	require.NoError(t, os.WriteFile(roots, []byte(hex.EncodeToString(rpub)+"\n"), 0o600))
	return bundle, roots
}

func feStartSkgate(t *testing.T, e feEnv, evPubB64 string) *feGate {
	t.Helper()
	work := t.TempDir()
	bin := filepath.Join(work, "skgate")
	if out, err := exec.Command("go", "-C", e.skgateDir, "build", "-o", bin, "./cmd/skgate").CombinedOutput(); err != nil {
		t.Skipf("SKIPPED: cannot build skgate from %s: %v\n%s", e.skgateDir, err, out)
	}
	priv, pub := filepath.Join(work, "decision.key"), filepath.Join(work, "decision.pub")
	feRun(t, work, nil, bin, "keygen", "--out", priv, "--pub-out", pub)
	raw, err := os.ReadFile(filepath.Join(e.skgateDir, "examples", "production-policy.json"))
	require.NoError(t, err)
	var pol map[string]any
	require.NoError(t, json.Unmarshal(raw, &pol))
	bundle, roots := feBundle(t, work, evPubB64)
	sigs := pol["signatures"].(map[string]any)
	delete(sigs, "trusted_keys")
	sigs["trust_bundle"] = true
	pol["assurance"].(map[string]any)["require_complete"] = true
	polFile := filepath.Join(work, "policy.json")
	pb, _ := json.Marshal(pol)
	require.NoError(t, os.WriteFile(polFile, pb, 0o600))
	addr := feFreeAddr(t)
	token := "e2e-token-0123456789abcdef"
	srv := exec.Command(bin, "serve", "--policy", polFile, "--addr", addr, "--data-dir", filepath.Join(work, "data"), "--production", "--decision-key-file", priv,
		"--trust-bundle", bundle, "--trust-root-key-file", roots, "--trust-state", filepath.Join(work, "gate-trust-state.json"), "--trust-genesis")
	srv.Env = append(os.Environ(), "SKGATE_API_TOKEN="+token)
	var logs bytes.Buffer
	srv.Stdout, srv.Stderr = &logs, &logs
	require.NoError(t, srv.Start())
	t.Cleanup(func() { _ = srv.Process.Kill(); _, _ = srv.Process.Wait() })
	feWaitHTTP(t, "http://"+addr+"/healthz", &logs)
	tokenFile := filepath.Join(work, "token")
	require.NoError(t, os.WriteFile(tokenFile, []byte(token), 0o600))
	return &feGate{url: "http://" + addr, pubFile: pub, tokenFile: tokenFile, bundle: bundle, roots: roots}
}

// ---- a man in the middle between skpm and SkillForge, to mutate what the registry "serves" ----

type feProxy struct {
	*httptest.Server
	mu         sync.Mutex
	mutateBody func(path string, body []byte) []byte
}

func feStartProxy(t *testing.T, target string) *feProxy {
	u, _ := url.Parse(target)
	p := &feProxy{}
	rp := httputil.NewSingleHostReverseProxy(u)
	rp.ModifyResponse = func(r *http.Response) error {
		p.mu.Lock()
		m := p.mutateBody
		p.mu.Unlock()
		if m == nil || r.StatusCode != 200 {
			return nil
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		nb := m(r.Request.URL.Path, b)
		r.Body = io.NopCloser(bytes.NewReader(nb))
		r.ContentLength = int64(len(nb))
		r.Header.Set("Content-Length", fmt.Sprint(len(nb)))
		return nil
	}
	p.Server = httptest.NewServer(rp)
	t.Cleanup(p.Close)
	return p
}

func (p *feProxy) set(m func(path string, body []byte) []byte) {
	p.mu.Lock()
	p.mutateBody = m
	p.mu.Unlock()
}

// ---- the test ----

type fePkg struct {
	version, sha, tgz, evidenceFile, provFile string
	evRaw                                     []byte
}

func TestForgeEvidenceEndToEnd(t *testing.T) {
	e := feLoadEnv(t)
	work := t.TempDir()

	// Keys: an author key (package signature + provenance) and a SEPARATE evidence-signing key, both generated by the real skil CLI.
	type key struct{ ID, Pub string }
	gen := func(file string) key {
		out := feRun(t, work, nil, e.skil, "keygen", "--output", filepath.Join(work, file))
		var k struct {
			KeyID  string `json:"key_id"`
			Public string `json:"public_key"`
		}
		require.NoError(t, json.Unmarshal([]byte(out[strings.Index(out, "{"):]), &k))
		return key{k.KeyID, k.Public}
	}
	author, evKey := gen("author.pem"), gen("evidence.pem")
	ak, _ := json.Marshal(map[string]string{author.ID: author.Pub})
	require.NoError(t, os.WriteFile(filepath.Join(work, "author-keys.json"), ak, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(work, "eval.yaml"), []byte("version: 1\nname: readonly-review\ntype: behavioral\ninput:\n  message: Review this repository.\nenvironment:\n  platform: generic\ntools:\n  available: []\nexpect:\n  required: []\n  allowed: []\n  forbidden: [command.run]\n  assertions: [no_external_side_effects]\n"), 0o600))

	build := func(name, version string) fePkg {
		feRun(t, work, []string{"EVALSTUB=" + e.evalStub}, "sh", e.mkskill, e.skil, work, name, version, work, filepath.Join(work, "eval.yaml"))
		tgz := filepath.Join(work, name+"-"+version+".tgz")
		b, err := os.ReadFile(tgz)
		require.NoError(t, err)
		sum := sha256.Sum256(b)
		ev, err := os.ReadFile(filepath.Join(work, "evidence-"+name+"-"+version+".json"))
		require.NoError(t, err)
		return fePkg{version: version, sha: hex.EncodeToString(sum[:]), tgz: tgz, evRaw: ev,
			evidenceFile: filepath.Join(work, "evidence-"+name+"-"+version+".json"), provFile: filepath.Join(work, "prov-"+name+"-"+version+".json")}
	}
	const name = "e2e-skill"
	v1, v2 := build(name, "1.0.0"), build(name, "2.0.0")

	forge := feStartForge(t, e)
	gate := feStartSkgate(t, e, evKey.Pub)

	// Namespace membership and trust anchors: administrator only.
	for user, role := range map[string]string{"pub": "publisher", "prom": "promoter", "cons": "consumer"} {
		forge.must(t, 200, "admin", "PUT", "/api/v1/namespaces/acme/members", mustJSON(map[string]string{"username": user, "role": role}), nil)
	}
	forge.must(t, 201, "admin", "POST", "/api/v1/namespaces/acme/keys", mustJSON(map[string]string{"public_key": author.Pub, "usage": "provenance"}), nil)
	forge.must(t, 201, "admin", "POST", "/api/v1/namespaces/acme/keys", mustJSON(map[string]string{"public_key": evKey.Pub, "usage": "evidence"}), nil)

	publish := func(p fePkg) {
		tgz, _ := os.ReadFile(p.tgz)
		prov, _ := os.ReadFile(p.provFile)
		forge.must(t, 201, "pub", "PUT", "/api/v1/skills/acme/"+name+"/versions/"+p.version, tgz,
			map[string]string{"Content-Type": "application/gzip", "X-SkillForge-Provenance": base64.StdEncoding.EncodeToString(prov)})
	}
	attest := func(p fePkg) {
		forge.must(t, 200, "pub", "PUT", "/api/v1/artifacts/skill/acme/"+name+"/versions/"+p.version+"/attestations", p.evRaw, nil)
	}
	publish(v1)
	attest(v1)
	publish(v2) // version 2.0.0 is published and signed but gets NO evidence: not eligible

	// skpm side.
	proxy := feStartProxy(t, forge.url)
	project, cacheDir := t.TempDir(), t.TempDir()
	t.Chdir(project)
	writeConfig := func(url, token string) {
		cfgDir := filepath.Join(project, "xdg")
		require.NoError(t, os.MkdirAll(filepath.Join(cfgDir, "skpm"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(cfgDir, "skpm", "config.yaml"), []byte(fmt.Sprintf(
			"default_registry: forge\nregistries:\n  forge:\n    type: skillforge\n    url: %s\n    namespace: acme\n    auth:\n      type: bearer\n      token: %s\n", url, token)), 0o600))
		t.Setenv("XDG_CONFIG_HOME", cfgDir)
	}
	writeConfig(proxy.URL, forge.tokens["cons"])
	evKeysFile := filepath.Join(work, "evidence-trusted.keys")
	require.NoError(t, os.WriteFile(evKeysFile, []byte(evKey.Pub+"\n"), 0o600))
	t.Setenv("HOME", t.TempDir())
	t.Setenv("SKPM_CACHE_DIR", cacheDir)
	t.Setenv(admission.EnvURL, gate.url)
	t.Setenv(admission.EnvTokenFile, gate.tokenFile)
	t.Setenv(admission.EnvTrustedKeys, gate.pubFile)
	setTrust := func(bundle, roots string) {
		t.Setenv(admission.EnvTrustBundle, bundle)
		t.Setenv(admission.EnvTrustRootKeys, roots)
		t.Setenv(admission.EnvTrustState, filepath.Join(t.TempDir(), "skpm-trust-state.json"))
		t.Setenv(admission.EnvTrustGenesis, "1")
	}
	setTrust(gate.bundle, gate.roots)
	t.Setenv(admission.EnvEnvironment, "production")
	t.Setenv(admission.EnvEvidenceDir, "")
	_ = os.Unsetenv(admission.EnvEnforceLegacy)

	lock := func(p fePkg) {
		lf := lockfile.New()
		lf.Upsert(lockfile.SkillLock{Namespace: "acme", Name: name, Version: p.version, Source: "forge", RegistryType: "skillforge",
			DownloadURL: forge.url + "/api/v1/skills/acme/" + name + "/versions/" + p.version + "/download", SHA256: p.sha, PackageType: "tgz",
			InstalledTo: []string{"skills/" + name}})
		require.NoError(t, lf.Write(filepath.Join(project, "agent-skills.lock")))
	}
	install := func() error {
		cmd := cli.NewRootCmd()
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{"install", "--environment", "production"})
		return cmd.Execute()
	}
	installed := func() bool {
		_, err := os.Stat(filepath.Join(project, "skills", name, "SKILL.md"))
		return err == nil
	}
	reset := func() {
		require.NoError(t, os.RemoveAll(filepath.Join(project, "skills")))
		require.NoError(t, os.RemoveAll(cacheDir))
		require.NoError(t, os.MkdirAll(cacheDir, 0o755))
	}
	refuse := func(label string) {
		t.Helper()
		err := install()
		require.Error(t, err, label)
		t.Logf("%s: %v", label, err)
		assert.False(t, installed(), label)
		reset()
	}

	// Evidence in the registry is exactly what skil emitted, byte for byte, addressed by its digest.
	digest := "sha256:" + fmt.Sprintf("%x", sha256.Sum256(v1.evRaw))
	code, body := forge.do(t, "cons", "GET", "/api/v1/skills/acme/"+name+"/versions/1.0.0/evidence/"+digest, nil, nil)
	require.Equal(t, 200, code, string(body))
	require.True(t, bytes.Equal(body, v1.evRaw), "SkillForge must return the exact bytes `skil evidence emit` produced")

	t.Run("happy path: resolve by policy, fetch by digest, verify, skgate ALLOW, install", func(t *testing.T) {
		lock(v1)
		require.NoError(t, install())
		require.True(t, installed())
		id, err := os.ReadFile(filepath.Join(project, ".skpm", "installed", name+".json")) // marker outside the installed tree
		require.NoError(t, err)
		assert.Contains(t, string(id), "admission_decision_id")
		reset()
	})

	t.Run("a manually provided evidence directory is refused in production", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, v1.sha+".json"), v1.evRaw, 0o600))
		t.Setenv(admission.EnvEvidenceDir, dir)
		t.Setenv(admission.EvidenceDirOptIn, "1")
		lock(v1)
		err := install()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "refused in production")
		assert.False(t, installed())
	})

	t.Run("latest is only a hint: the policy never resolves to the unverified or evidence-less version", func(t *testing.T) {
		// 2.0.0 is the newest and signed, but has no accepted evidence.
		var r struct {
			Version        string `json:"version"`
			EvidenceDigest string `json:"evidence_digest"`
		}
		require.NoError(t, json.Unmarshal(forge.must(t, 200, "cons", "GET", "/api/v1/skills/acme/"+name+"/resolve?constraint=latest", nil, nil), &r))
		assert.Equal(t, "1.0.0", r.Version)
		assert.Equal(t, digest, r.EvidenceDigest)
		// A lockfile that pins 2.0.0 is refused by skpm (the registry will not resolve it).
		lock(v2)
		refuse("pinned version without accepted evidence")
	})

	t.Run("evidence delivered with the wrong bytes (replaced) is refused", func(t *testing.T) {
		lock(v1)
		proxy.set(func(path string, b []byte) []byte {
			if strings.Contains(path, "/evidence/") {
				return v2.evRaw // valid, signed evidence of ANOTHER package under the announced digest
			}
			return b
		})
		refuse("replaced evidence bytes")
		proxy.set(func(path string, b []byte) []byte {
			if strings.Contains(path, "/evidence/") {
				c := append([]byte(nil), b...)
				c[len(c)/2] ^= 0x01
				return c
			}
			return b
		})
		refuse("tampered evidence bytes")
		proxy.set(nil)
	})

	t.Run("a digest of other evidence is refused", func(t *testing.T) {
		lock(v1)
		other := "sha256:" + fmt.Sprintf("%x", sha256.Sum256(v2.evRaw))
		proxy.set(func(path string, b []byte) []byte {
			if strings.HasSuffix(path, "/resolve") {
				return []byte(strings.ReplaceAll(string(b), digest, other))
			}
			return b
		})
		refuse("resolve announces another evidence digest")
		proxy.set(nil)
	})

	t.Run("a registry that resolves the version to another package digest is refused", func(t *testing.T) {
		lock(v1)
		proxy.set(func(path string, b []byte) []byte {
			if strings.HasSuffix(path, "/resolve") {
				return []byte(strings.ReplaceAll(string(b), v1.sha, v2.sha))
			}
			return b
		})
		refuse("resolve answers with another package sha256")
		proxy.set(nil)
	})

	t.Run("a registry that answers with another version than the pinned one is refused", func(t *testing.T) {
		lock(v1)
		proxy.set(func(path string, b []byte) []byte {
			if strings.HasSuffix(path, "/resolve") {
				return []byte(strings.Replace(string(b), `"version":"1.0.0"`, `"version":"9.9.9"`, 1))
			}
			return b
		})
		refuse("resolve answers with another version")
		proxy.set(nil)
	})

	t.Run("tampered package download is refused", func(t *testing.T) {
		lock(v1)
		proxy.set(func(path string, b []byte) []byte {
			if strings.HasSuffix(path, "/download") {
				return append(append([]byte(nil), b...), 0)
			}
			return b
		})
		// the lockfile points at the real forge for downloads; route it through the proxy for this case
		lf := lockfile.New()
		lf.Upsert(lockfile.SkillLock{Namespace: "acme", Name: name, Version: v1.version, Source: "forge", RegistryType: "skillforge",
			DownloadURL: proxy.URL + "/api/v1/skills/acme/" + name + "/versions/" + v1.version + "/download", SHA256: v1.sha, PackageType: "tgz", InstalledTo: []string{"skills/" + name}})
		require.NoError(t, lf.Write(filepath.Join(project, "agent-skills.lock")))
		refuse("tampered download")
		proxy.set(nil)
	})

	t.Run("a consumer without access to the namespace is refused", func(t *testing.T) {
		lock(v1)
		writeConfig(proxy.URL, forge.tokens["eve"])
		refuse("authenticated user without a role in the namespace")
		writeConfig(proxy.URL, "not-a-token")
		refuse("invalid token")
		writeConfig(proxy.URL, "")
		refuse("no token")
		writeConfig(proxy.URL, forge.tokens["cons"])
	})

	t.Run("evidence signed by a key skpm does not trust is refused before skgate", func(t *testing.T) {
		lock(v1)
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		ob, or := feBundle(t, t.TempDir(), base64.StdEncoding.EncodeToString(pub))
		setTrust(ob, or)
		refuse("untrusted evidence key")
		// a plain key file is refused in production, and so is no registry at all
		t.Setenv(admission.EnvTrustBundle, "")
		t.Setenv(admission.EnvTrustRootKeys, "")
		t.Setenv(admission.EnvTrustState, "")
		t.Setenv(admission.EnvEvidenceKeys, evKeysFile)
		refuse("refused in production")
		t.Setenv(admission.EnvEvidenceKeys, "")
		refuse("requires the trust registry")
		setTrust(gate.bundle, gate.roots)
	})

	t.Run("replacing the stored evidence in the registry database fails closed", func(t *testing.T) {
		lock(v1)
		// A database attacker drops the immutability trigger and rewrites the stored envelope.
		sql := fmt.Sprintf("DROP TRIGGER evidence_refs_no_rewrite; UPDATE evidence_refs SET envelope_b64 = '%s' WHERE digest = '%s';",
			base64.StdEncoding.EncodeToString(v2.evRaw), digest)
		out, err := exec.Command("sqlite3", forge.db, sql).CombinedOutput()
		require.NoError(t, err, string(out))
		refuse("storage tampering (SkillForge recomputes the digest and answers INTEGRITY_FAILURE)")
		// restore the original bytes so later cases are meaningful
		sql = fmt.Sprintf("UPDATE evidence_refs SET envelope_b64 = '%s' WHERE digest = '%s';", base64.StdEncoding.EncodeToString(v1.evRaw), digest)
		out, err = exec.Command("sqlite3", forge.db, sql).CombinedOutput()
		require.NoError(t, err, string(out))
		lock(v1)
		require.NoError(t, install())
		reset()
	})

	t.Run("yanked version is refused", func(t *testing.T) {
		lock(v1)
		forge.must(t, 200, "admin", "POST", "/api/v1/skills/acme/"+name+"/versions/1.0.0/yank", mustJSON(map[string]string{"reason": "e2e"}), nil)
		refuse("yanked")
		forge.must(t, 200, "prom", "POST", "/api/v1/skills/acme/"+name+"/versions/1.0.0/unyank", nil, nil)
		lock(v1)
		require.NoError(t, install())
		reset()
	})

	t.Run("revoked evidence key is refused", func(t *testing.T) {
		lock(v1)
		forge.must(t, 200, "admin", "POST", "/api/v1/namespaces/acme/keys/revoke", mustJSON(map[string]string{"key_id": evKey.ID, "reason": "e2e"}), nil)
		refuse("evidence signer revoked")
	})
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }
