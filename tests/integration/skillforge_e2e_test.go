//go:build e2e

package integration

// Cross-repository E2E contract test between skpm and SkillForge.
//
// Unlike tests/integration/*_test.go (build tag "integration"), which mock out the registry HTTP API in-process, this test builds and runs
// the real SkillForge skill-registry binary from a sibling checkout and drives it through skpm's actual registry.SkillForgeRegistry client
// and CLI - the same code paths `skpm publish`, `skpm add` and the admission evidence source use in production. skpm and SkillForge are
// developed in separate repositories; SkillForge's toolchain.yml compatibility job runs this test against its own main and releases.
//
// It follows SkillForge's server-verified trust contract (SkillForge docs/TRUST_MODEL.md):
//
//   - authentication is on (no loopback development switch): a per-run bootstrap administrator with a random password, separate publisher,
//     promoter and consumer identities (separation of duties), namespace membership and trust anchors granted by the administrator;
//   - a version only resolves when the server itself verified its signed provenance (Ed25519 DSSE in X-SkillForge-Provenance, sent by skpm's
//     publish client) and accepted signed security evidence bound to the stored package digest and tree digest;
//   - skpm resolves by the verified-evidence policy, downloads and byte-verifies the package, recomputes the tree digest the evidence is bound
//     to, fetches evidence and provenance by digest and verifies the evidence signature locally (admission.VerifyEvidenceDelivery);
//   - negative: an anonymous publish, provenance from an unregistered key, an unsigned version (409 VERSION_NOT_ELIGIBLE, `skpm add` exit 5)
//     and a tampered download (`skpm add` exit 5) are all refused.
//
// The signed security evidence is produced here by a test-held evidence key with a CLEAR verdict: the CI job has no skil checkout, and this
// test checks the registry contract (verification, binding, eligibility, transport), not a scanner. SkillForge verifies it cryptographically
// like any other evidence; nothing in the registry is set by the client. The full chain with evidence emitted by the real skil binary and a
// real skgate decision is TestForgeEvidenceEndToEnd (forge_evidence_e2e_test.go).
//
// Requires a local SkillForge checkout. Resolved, in order:
//  1. SKILLFORGE_REPO env var, if set.
//  2. ../SkillForge relative to this repo's root (sibling checkouts).
//
// A missing checkout or a failing build is a test failure, never a skip: the compatibility job must not report a PASS it did not run.
//
// Run manually with:
//
//	SKILLFORGE_REPO=/path/to/SkillForge go test -tags e2e ./tests/integration/ -run TestSkillForgeE2E -v

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	"github.com/domehahn/skpm/v2/internal/config"
	"github.com/domehahn/skpm/v2/internal/registry"
	"github.com/domehahn/skpm/v2/internal/skill"
	"github.com/domehahn/skpm/v2/internal/treedigest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// findSkillForgeRepo resolves the SkillForge checkout to build against, or returns "" if none can be found.
func findSkillForgeRepo(t *testing.T) string {
	t.Helper()
	if v := os.Getenv("SKILLFORGE_REPO"); v != "" {
		if _, err := os.Stat(filepath.Join(v, "skill-registry", "go.mod")); err == nil {
			return v
		}
		t.Fatalf("SKILLFORGE_REPO=%q does not contain skill-registry/go.mod", v)
	}
	wd, err := os.Getwd()
	require.NoError(t, err)
	// tests/integration -> repo root is two levels up.
	sibling := filepath.Join(wd, "..", "..", "..", "SkillForge")
	if _, err := os.Stat(filepath.Join(sibling, "skill-registry", "go.mod")); err == nil {
		return sibling
	}
	return ""
}

// freeTCPPort picks an available loopback port (small inherent race with the child binding it; acceptable for a test server).
func freeTCPPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func randomSecret(t *testing.T) string {
	t.Helper()
	b := make([]byte, 18)
	_, err := rand.Read(b)
	require.NoError(t, err)
	// Mixed classes so any password policy is satisfied; the random part carries the entropy.
	return "Sf-" + base64.RawURLEncoding.EncodeToString(b) + "-9a"
}

// sfServer is a running SkillForge with real authentication and the identities of this run.
type sfServer struct {
	url    string
	tokens map[string]string
}

func (s *sfServer) do(t *testing.T, user, method, path string, body []byte, headers map[string]string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, s.url+path, bytes.NewReader(body))
	require.NoError(t, err)
	if tok := s.tokens[user]; tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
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

func (s *sfServer) must(t *testing.T, want int, user, method, path string, body []byte) []byte {
	t.Helper()
	code, out := s.do(t, user, method, path, body, nil)
	require.Equal(t, want, code, "%s %s as %s: %s", method, path, user, out)
	return out
}

func (s *sfServer) login(t *testing.T, user, password string) {
	t.Helper()
	out := s.must(t, http.StatusOK, "", http.MethodPost, "/api/v1/auth/login", mustJSON(map[string]string{"username": user, "password": password}))
	var r struct {
		Token string `json:"token"`
	}
	require.NoError(t, json.Unmarshal(out, &r))
	require.NotEmpty(t, r.Token, "login answered without a token")
	s.tokens[user] = r.Token
}

// startSkillForge builds the SkillForge skill-registry binary and runs it on 127.0.0.1 against an ephemeral SQLite database with
// authentication enabled and a per-run bootstrap administrator. The loopback development switch is explicitly turned off, even if the
// calling environment exports it.
func startSkillForge(t *testing.T, repoDir string) *sfServer {
	t.Helper()
	registryDir := filepath.Join(repoDir, "skill-registry")
	binPath := filepath.Join(t.TempDir(), "skill-registry-e2e")
	build := exec.Command("go", "build", "-o", binPath, "./cmd/skill-registry")
	build.Dir = registryDir
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("could not build SkillForge skill-registry binary: %v\n%s", err, out)
	}

	addr := fmt.Sprintf("127.0.0.1:%d", freeTCPPort(t))
	workDir := t.TempDir() // no config.yaml here -> defaults + environment
	dataDir := filepath.Join(workDir, "data")
	require.NoError(t, os.MkdirAll(dataDir, 0o755))
	adminUser, adminPass := "e2e-admin", randomSecret(t)

	cmd := exec.Command(binPath, "-config", "./config.yaml")
	cmd.Dir = workDir
	cmd.Env = append(os.Environ(),
		"SKILL_REGISTRY_ADDR="+addr,
		"SKILL_REGISTRY_DATA_DIR="+dataDir,
		"SKILL_REGISTRY_DB_DRIVER=sqlite",
		"SKILL_REGISTRY_DB_PATH="+filepath.Join(dataDir, "registry.db"),
		"SKILL_REGISTRY_AUTH_ENABLED=true",
		// Last value wins: real authentication regardless of what the CI step exports.
		"SKILL_REGISTRY_AUTH_INSECURE_LOOPBACK_DEV=false",
		"SKILL_REGISTRY_AUTH_BCRYPT_COST=4", // test speed only; production check demands >= 12
		"SKILL_REGISTRY_INITIAL_ADMIN_USER="+adminUser,
		"SKILL_REGISTRY_INITIAL_ADMIN_PASSWORD="+adminPass,
		"SKILL_REGISTRY_INITIAL_ADMIN_EMAIL=e2e-admin@example.test",
	)
	logFile, err := os.Create(filepath.Join(workDir, "server.log"))
	require.NoError(t, err)
	cmd.Stdout, cmd.Stderr = logFile, logFile
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		logFile.Close()
		if t.Failed() {
			b, _ := os.ReadFile(filepath.Join(workDir, "server.log"))
			t.Logf("SkillForge server log:\n%s", b)
		}
	})

	base := "http://" + addr
	healthy := false
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if resp, err := http.Get(base + "/healthz"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				healthy = true
				break
			}
		}
	}
	if !healthy {
		t.Fatalf("SkillForge did not become healthy at %s", base)
	}
	s := &sfServer{url: base, tokens: map[string]string{}}
	s.login(t, adminUser, adminPass)
	s.tokens["admin"] = s.tokens[adminUser]
	return s
}

// ── signing (Ed25519 DSSE, the envelope format skil writes) ──────────────

type dsseKey struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newDSSEKey(t *testing.T) dsseKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	return dsseKey{pub, priv}
}

func (k dsseKey) id() string     { return admission.KeyID(k.pub) }
func (k dsseKey) pubB64() string { return base64.StdEncoding.EncodeToString(k.pub) }
func (k dsseKey) sign(pt string, payload []byte) []byte {
	sig := ed25519.Sign(k.priv, []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(pt), pt, len(payload), payload)))
	return mustJSON(map[string]any{"payloadType": pt, "payload": base64.StdEncoding.EncodeToString(payload),
		"signatures": []map[string]string{{"keyid": k.id(), "sig": base64.StdEncoding.EncodeToString(sig)}}})
}

// provenanceEnvelope is an in-toto v1 statement (SLSA provenance predicate) for the package, signed with the provenance key.
func provenanceEnvelope(t *testing.T, k dsseKey, name, shaHex string) []byte {
	t.Helper()
	st := map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       []map[string]any{{"name": name, "digest": map[string]string{"sha256": shaHex}}},
		"predicateType": "https://slsa.dev/provenance/v1",
		"predicate": map[string]any{
			"buildDefinition": map[string]any{"buildType": "https://github.com/domehahn/skpm/e2e",
				"externalParameters": map[string]string{"source_repository": "https://github.com/domehahn/skpm", "source_commit": strings.Repeat("a", 40)}},
			"runDetails": map[string]any{"builder": map[string]string{"id": "skpm-e2e"},
				"metadata": map[string]string{"finishedOn": time.Now().UTC().Format(time.RFC3339)}},
		},
	}
	return k.sign(admission.ProvenancePayloadType, mustJSON(st))
}

// Security evidence v1 as skil emits it (same fields and canonical digest as SkillForge internal/trust and skil internal/evidence).
type evSubject struct {
	Digest       string `json:"digest"`
	ArtifactType string `json:"artifact_type"`
	Name         string `json:"name,omitempty"`
	Version      string `json:"version,omitempty"`
	TreeDigest   string `json:"tree_digest,omitempty"`
}
type evScan struct {
	Status        string `json:"status"`
	Verdict       string `json:"verdict"`
	CriticalCount int    `json:"critical_count"`
	HighCount     int    `json:"high_count"`
	MediumCount   int    `json:"medium_count"`
	LowCount      int    `json:"low_count"`
}
type evVerification struct {
	DeclaredVsObservedMatch bool     `json:"declared_vs_observed_match"`
	Mismatches              []string `json:"mismatches"`
}
type evAssurance struct {
	ClosureState               string  `json:"closure_state"`
	CompletenessClassification string  `json:"completeness_classification"`
	CompletionRatio            float64 `json:"completion_ratio"`
}
type evRisk struct {
	TrustScore float64 `json:"trust_score"`
	TrustLevel string  `json:"trust_level"`
}

func evidenceEnvelope(t *testing.T, k dsseKey, name, version, shaHex, tree string) []byte {
	t.Helper()
	issued := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	subject := evSubject{Digest: "sha256:" + shaHex, ArtifactType: "skill-package", Name: name, Version: version, TreeDigest: tree}
	scan := evScan{Status: "PASS", Verdict: "CLEAR"}
	verification := evVerification{DeclaredVsObservedMatch: true, Mismatches: []string{}}
	assurance := evAssurance{ClosureState: "SAFE", CompletenessClassification: "complete", CompletionRatio: 1}
	caps := []string{}
	risk := evRisk{TrustScore: 1, TrustLevel: "high"}
	canonical := mustJSON(struct {
		SchemaVersion   string         `json:"schema_version"`
		Provider        string         `json:"provider"`
		ProviderVersion string         `json:"provider_version"`
		Subject         evSubject      `json:"subject"`
		Scan            evScan         `json:"scan"`
		Verification    evVerification `json:"verification"`
		Assurance       evAssurance    `json:"assurance"`
		Capabilities    []string       `json:"capabilities"`
		Risk            evRisk         `json:"risk"`
		Complete        bool           `json:"complete"`
		IssuedAt        string         `json:"issued_at"`
	}{"1.0", "skil", "e2e", subject, scan, verification, assurance, caps, risk, true, issued.Format(time.RFC3339)})
	sum := sha256.Sum256(canonical)
	payload := mustJSON(map[string]any{
		"schema_version": "1.0", "provider": "skil", "provider_version": "e2e", "subject": subject, "scan": scan,
		"verification": verification, "assurance": assurance, "capabilities": caps, "risk": risk, "complete": true,
		"issued_at": issued.Format(time.RFC3339), "expires_at": issued.Add(24 * time.Hour).Format(time.RFC3339),
		"evidence_digest": "sha256:" + hex.EncodeToString(sum[:]),
	})
	return k.sign(admission.EvidencePayloadType, payload)
}

// ── the test ─────────────────────────────────────────────────────────────

// TestSkillForgeE2EPublishResolveDownload publishes the fixture through skpm's real registry client against a live SkillForge with real
// authentication, makes the version eligible the only way the server allows (verified provenance + accepted signed evidence), then resolves,
// downloads and verifies it through skpm's client and evidence verification, and checks the refusals.
func TestSkillForgeE2EPublishResolveDownload(t *testing.T) {
	repoDir := findSkillForgeRepo(t)
	if repoDir == "" {
		t.Fatal("no SkillForge checkout found (set SKILLFORGE_REPO or check out ../SkillForge next to skpm); the contract test cannot run")
	}
	sf := startSkillForge(t, repoDir)
	ctx := context.Background()
	const namespace = "e2e-test"

	// Identities: one per duty. Only the administrator manages users, membership and trust anchors.
	passwords := map[string]string{}
	for _, u := range []string{"pub", "maint", "prom", "cons", "outsider"} {
		passwords[u] = randomSecret(t)
		sf.must(t, http.StatusCreated, "admin", http.MethodPost, "/api/v1/admin/users",
			mustJSON(map[string]any{"username": u, "password": passwords[u], "email": u + "@example.test", "role": "user", "email_verified": true}))
		sf.login(t, u, passwords[u])
	}
	for user, role := range map[string]string{"pub": "publisher", "maint": "maintainer", "prom": "promoter", "cons": "consumer"} {
		sf.must(t, http.StatusOK, "admin", http.MethodPut, "/api/v1/namespaces/"+namespace+"/members", mustJSON(map[string]string{"username": user, "role": role}))
	}
	provKey, evKey, rogueKey := newDSSEKey(t), newDSSEKey(t), newDSSEKey(t)
	for _, k := range []struct {
		key   dsseKey
		usage string
	}{{provKey, "provenance"}, {evKey, "evidence"}} {
		var got struct {
			KeyID string `json:"key_id"`
		}
		require.NoError(t, json.Unmarshal(sf.must(t, http.StatusCreated, "admin", http.MethodPost, "/api/v1/namespaces/"+namespace+"/keys",
			mustJSON(map[string]string{"public_key": k.key.pubB64(), "usage": k.usage})), &got))
		require.Equal(t, k.key.id(), got.KeyID, "SkillForge and skpm must derive the same key id")
	}
	// A publisher cannot register trust anchors.
	code, body := sf.do(t, "pub", http.MethodPost, "/api/v1/namespaces/"+namespace+"/keys", mustJSON(map[string]string{"public_key": rogueKey.pubB64(), "usage": "evidence"}), nil)
	require.Equal(t, http.StatusForbidden, code, string(body))

	clientFor := func(user, url string) *registry.GenericHTTPRegistry {
		return registry.NewSkillForgeRegistry("skillforge-e2e", config.RegistryConfig{
			Type: "skillforge", URL: url, Namespace: namespace,
			Auth: config.AuthConfig{Type: "bearer", Token: sf.tokens[user]},
		})
	}
	pubReg, consReg := clientFor("pub", sf.url), clientFor("cons", sf.url)

	pkgV1 := packageFixture(t, ctx, "1.0.0")
	pkgV2 := packageFixture(t, ctx, "1.0.1")
	publishReq := func(p *skill.PackageResult, provenance []byte) registry.PublishRequest {
		return registry.PublishRequest{ArtifactPath: p.OutputPath, Manifest: skill.SkillManifest{Name: p.Name, Version: p.Version},
			SHA256: p.SHA256, PackageType: "zip", Provenance: provenance}
	}

	// ── Publish refusals ─────────────────────────────────────────────
	t.Run("anonymous publish is refused", func(t *testing.T) {
		_, err := clientFor("nobody", sf.url).Publish(ctx, publishReq(pkgV1, nil))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "HTTP 401")
	})
	t.Run("authenticated user without a namespace role cannot publish", func(t *testing.T) {
		_, err := clientFor("outsider", sf.url).Publish(ctx, publishReq(pkgV1, nil))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "HTTP 403")
	})
	t.Run("provenance signed by an unregistered key aborts the publish", func(t *testing.T) {
		_, err := pubReg.Publish(ctx, publishReq(pkgV1, provenanceEnvelope(t, rogueKey, pkgV1.Name, pkgV1.SHA256)))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "SIGNATURE_REJECTED")
	})
	t.Run("provenance for another digest aborts the publish", func(t *testing.T) {
		_, err := pubReg.Publish(ctx, publishReq(pkgV1, provenanceEnvelope(t, provKey, pkgV1.Name, pkgV2.SHA256)))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "SIGNATURE_REJECTED")
	})

	// ── Publish with signed provenance through skpm's client ────────
	var pub registry.PublishingRegistry = pubReg
	pubResult, err := pub.Publish(ctx, publishReq(pkgV1, provenanceEnvelope(t, provKey, pkgV1.Name, pkgV1.SHA256)))
	require.NoError(t, err, "publish with verified provenance against live SkillForge failed")
	require.True(t, pubResult.Created)
	require.Equal(t, pkgV1.Name, pubResult.Name)
	require.Equal(t, pkgV1.Version, pubResult.Version)
	require.Equal(t, pkgV1.SHA256, pubResult.SHA256)
	var meta struct {
		SignatureStatus string `json:"signature_status"`
		ScanStatus      string `json:"scan_status"`
	}
	require.NoError(t, json.Unmarshal(sf.must(t, http.StatusOK, "cons", http.MethodGet, "/api/v1/artifacts/skill/"+namespace+"/"+pkgV1.Name+"/versions/"+pkgV1.Version, nil), &meta))
	require.Equal(t, "verified", meta.SignatureStatus, "the server must have verified the provenance skpm forwarded")
	require.Equal(t, "pending", meta.ScanStatus)

	// 1.0.1 is published without provenance and gets no evidence: unsigned, never eligible.
	_, err = pubReg.Publish(ctx, publishReq(pkgV2, nil))
	require.NoError(t, err)

	// Signed but no evidence yet: not eligible.
	_, err = consReg.ResolveVerified(ctx, registry.SkillRef{Namespace: namespace, Name: pkgV1.Name}, pkgV1.Version)
	require.ErrorIs(t, err, registry.ErrNotEligible)

	// ── Signed security evidence bound to the stored package tree ───
	zipBytes, err := os.ReadFile(pkgV1.OutputPath)
	require.NoError(t, err)
	tree, err := treedigest.DigestArchive(filepath.Base(pkgV1.OutputPath), zipBytes, treedigest.DefaultLimits())
	require.NoError(t, err)
	attPath := "/api/v1/artifacts/skill/" + namespace + "/" + pkgV1.Name + "/versions/" + pkgV1.Version + "/attestations"
	t.Run("evidence bound to another tree is refused", func(t *testing.T) {
		other := "sha256:" + strings.Repeat("0", 64)
		code, body := sf.do(t, "pub", http.MethodPut, attPath, evidenceEnvelope(t, evKey, pkgV1.Name, pkgV1.Version, pkgV1.SHA256, other), nil)
		assert.GreaterOrEqual(t, code, 400, string(body))
	})
	t.Run("evidence signed by an unregistered key is refused", func(t *testing.T) {
		code, body := sf.do(t, "pub", http.MethodPut, attPath, evidenceEnvelope(t, rogueKey, pkgV1.Name, pkgV1.Version, pkgV1.SHA256, tree), nil)
		assert.GreaterOrEqual(t, code, 400, string(body))
	})
	evidence := evidenceEnvelope(t, evKey, pkgV1.Name, pkgV1.Version, pkgV1.SHA256, tree)
	sf.must(t, http.StatusOK, "pub", http.MethodPut, attPath, evidence)
	require.NoError(t, json.Unmarshal(sf.must(t, http.StatusOK, "cons", http.MethodGet, "/api/v1/artifacts/skill/"+namespace+"/"+pkgV1.Name+"/versions/"+pkgV1.Version, nil), &meta))
	require.Equal(t, "passed", meta.ScanStatus, "the server must derive scan_status=passed from the accepted evidence")
	evidenceDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(evidence))

	ref := registry.SkillRef{Namespace: namespace, Name: pkgV1.Name}
	vref := registry.SkillVersionRef{Namespace: namespace, Name: pkgV1.Name, Version: pkgV1.Version}

	// ── Resolve by policy, download, verify (consumer identity) ─────
	res, err := consReg.ResolveVerified(ctx, ref, pkgV1.Version)
	require.NoError(t, err, "verified-evidence resolve against live SkillForge failed")
	require.Equal(t, pkgV1.Version, res.Version)
	require.Equal(t, pkgV1.SHA256, res.SHA256)
	require.Equal(t, "verified-evidence", res.Policy)
	require.Equal(t, "verified", res.Signature)
	require.Equal(t, "passed", res.Scan)
	require.Equal(t, evidenceDigest, res.EvidenceDigest, "resolve must announce exactly the evidence the version was chosen on")

	latest, err := consReg.ResolveVerified(ctx, ref, "latest")
	require.NoError(t, err)
	require.Equal(t, pkgV1.Version, latest.Version, "latest is a hint: the newer unsigned 1.0.1 is never chosen")

	artifact, err := consReg.Resolve(ctx, registry.ResolveRequest{Ref: ref, Constraint: pkgV1.Version})
	require.NoError(t, err, "resolve against live SkillForge failed")
	require.Equal(t, pkgV1.Version, artifact.Version)
	require.Equal(t, pkgV1.SHA256, artifact.SHA256)
	require.Equal(t, "zip", artifact.PackageType)
	require.NotEmpty(t, artifact.DownloadURL)

	var buf bytes.Buffer
	require.NoError(t, consReg.Download(ctx, artifact, &buf))
	sum := sha256.Sum256(buf.Bytes())
	require.Equal(t, pkgV1.SHA256, hex.EncodeToString(sum[:]), "downloaded artifact digest does not match the published SHA256")
	gotTree, err := treedigest.DigestArchive("download.zip", buf.Bytes(), treedigest.DefaultLimits())
	require.NoError(t, err)
	require.Equal(t, tree, gotTree, "the downloaded tree must be the tree the evidence is bound to")

	// Evidence by digest, verified locally against skpm's own trusted evidence keys (the registry is not the root of trust).
	evBody, err := consReg.FetchEvidence(ctx, vref, res.EvidenceDigest)
	require.NoError(t, err)
	require.True(t, bytes.Equal(evidence, evBody), "SkillForge must serve the accepted evidence byte for byte")
	trusted, err := admission.ParseEvidenceKeys([]byte(evKey.pubB64() + "\n"))
	require.NoError(t, err)
	require.NoError(t, admission.VerifyEvidenceDelivery(evBody, res.EvidenceDigest, res.SHA256, trusted, time.Now()))
	untrusted, err := admission.ParseEvidenceKeys([]byte(rogueKey.pubB64() + "\n"))
	require.NoError(t, err)
	require.Error(t, admission.VerifyEvidenceDelivery(evBody, res.EvidenceDigest, res.SHA256, untrusted, time.Now()), "evidence from a key skpm does not trust must be refused")

	// The provenance the version was verified on, through the evidence index (what skpm forwards to skgate).
	refs, err := consReg.ListEvidence(ctx, vref)
	require.NoError(t, err)
	require.Equal(t, evidenceDigest, refs["scan"])
	require.NotEmpty(t, refs["provenance"])
	provBody, err := consReg.FetchEvidence(ctx, vref, refs["provenance"])
	require.NoError(t, err)
	require.NoError(t, admission.VerifyDigest(provBody, refs["provenance"]))
	require.NoError(t, admission.ValidateSupportingEnvelope(provBody, admission.ProvenancePayloadType))

	t.Run("evidence is never served to an identity without the consumer role", func(t *testing.T) {
		_, err := clientFor("outsider", sf.url).FetchEvidence(ctx, vref, res.EvidenceDigest)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "HTTP 403")
		_, err = clientFor("nobody", sf.url).FetchEvidence(ctx, vref, res.EvidenceDigest)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "HTTP 401")
	})

	// ── Promotion: promoter role only, never the publisher ──────────
	tagPath := "/api/v1/skills/" + namespace + "/" + pkgV1.Name + "/dist-tags/stable"
	code, body = sf.do(t, "pub", http.MethodPut, tagPath, mustJSON(map[string]string{"version": pkgV1.Version}), nil)
	require.Equal(t, http.StatusForbidden, code, "a publisher must not promote: %s", body)
	code, body = sf.do(t, "prom", http.MethodPut, "/api/v1/skills/"+namespace+"/"+pkgV1.Name+"/dist-tags/unsigned", mustJSON(map[string]string{"version": pkgV2.Version}), nil)
	require.GreaterOrEqual(t, code, 400, "an unsigned version must not be promotable: %s", body)
	sf.must(t, http.StatusOK, "prom", http.MethodPut, tagPath, mustJSON(map[string]string{"version": pkgV1.Version}))
	stable, err := consReg.ResolveVerified(ctx, ref, "stable")
	require.NoError(t, err)
	require.Equal(t, pkgV1.Version, stable.Version)
	require.Equal(t, evidenceDigest, stable.EvidenceDigest)

	// ── Discovery and governance ─────────────────────────────────────
	disc, ok := interface{}(consReg).(registry.DiscoveryRegistry)
	require.True(t, ok, "SkillForgeRegistry must implement registry.DiscoveryRegistry")
	info, err := disc.Info(ctx, ref)
	require.NoError(t, err)
	require.Equal(t, pkgV1.Name, info.Name)

	// Informational attestation records (POST, maintainer role) are stored but never change a status.
	att, ok := interface{}(clientFor("maint", sf.url)).(registry.AttestationRegistry)
	require.True(t, ok, "SkillForgeRegistry must implement registry.AttestationRegistry")
	predicateFor := func(p *skill.PackageResult) []byte {
		return mustJSON(map[string]any{"version": 1, "subject": map[string]string{"name": p.Name, "version": p.Version, "sha256": p.SHA256},
			"producer": map[string]string{"name": "skil", "version": "e2e-test"}, "result": map[string]any{"status": "pass", "verdict": "clear", "risk_score": 0}})
	}
	predicate := predicateFor(pkgV1)
	attRec, err := att.Attest(ctx, vref, registry.AttestationRequest{Type: "scan", Digest: pkgV1.SHA256, Predicate: predicate})
	require.NoError(t, err, "informational attest against live SkillForge failed")
	require.Equal(t, "scan", attRec.Type)
	listed, err := att.ListAttestations(ctx, vref)
	require.NoError(t, err)
	require.NotEmpty(t, listed)
	code, body = sf.do(t, "maint", http.MethodPost, "/api/v1/artifacts/skill/"+namespace+"/"+pkgV2.Name+"/versions/"+pkgV2.Version+"/attestations",
		mustJSON(map[string]any{"type": "scan", "digest": pkgV2.SHA256, "predicate": json.RawMessage(predicateFor(pkgV2))}), nil)
	require.Less(t, code, 300, string(body))
	_, err = consReg.ResolveVerified(ctx, ref, pkgV2.Version)
	require.ErrorIs(t, err, registry.ErrNotEligible, "an informational attestation must never make a version eligible")

	// ── skpm CLI refusals (no admission service is needed: both fail before admission) ──
	project := t.TempDir()
	t.Chdir(project)
	writeConfig := func(url string) {
		cfgDir := filepath.Join(project, "xdg")
		require.NoError(t, os.MkdirAll(filepath.Join(cfgDir, "skpm"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(cfgDir, "skpm", "config.yaml"), []byte(fmt.Sprintf(
			"default_registry: forge\nregistries:\n  forge:\n    type: skillforge\n    url: %s\n    namespace: %s\n    auth:\n      type: bearer\n      token: %s\n",
			url, namespace, sf.tokens["cons"])), 0o600))
		t.Setenv("XDG_CONFIG_HOME", cfgDir)
	}
	t.Setenv("HOME", t.TempDir())
	skpmAdd := func(arg string) error {
		t.Setenv("SKPM_CACHE_DIR", t.TempDir()) // fresh cache: nothing may be served from an earlier download
		cmd := cli.NewRootCmd()
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{"add", arg})
		return cmd.Execute()
	}
	requireIntegrityRefusal := func(t *testing.T, err error, contains string) {
		t.Helper()
		require.Error(t, err)
		var ie *cli.IntegrityError
		require.True(t, errors.As(err, &ie), "want an integrity refusal (exit 5), got %T: %v", err, err)
		assert.Contains(t, err.Error(), contains)
		_, statErr := os.Stat(filepath.Join(project, "agent-skills.lock"))
		assert.True(t, os.IsNotExist(statErr), "nothing may be pinned after a refusal")
	}

	t.Run("unsigned version: 409 VERSION_NOT_ELIGIBLE, skpm add refuses with exit 5", func(t *testing.T) {
		writeConfig(sf.url)
		requireIntegrityRefusal(t, skpmAdd(namespace+"/"+pkgV2.Name+"@"+pkgV2.Version), "VERSION_NOT_ELIGIBLE")
	})

	t.Run("tampered download: skpm add refuses with exit 5", func(t *testing.T) {
		proxy := feStartProxy(t, sf.url)
		proxy.set(func(path string, b []byte) []byte {
			if strings.HasSuffix(path, "/download") {
				c := append([]byte(nil), b...)
				c[len(c)/2] ^= 0x01
				return c
			}
			return b
		})
		writeConfig(proxy.URL)
		requireIntegrityRefusal(t, skpmAdd(namespace+"/"+pkgV1.Name+"@"+pkgV1.Version), "SHA256 mismatch")
	})

	// ── Withdrawal ───────────────────────────────────────────────────
	// Yank and deprecate need the maintainer role in SkillForge's handlers (governVersion).
	gov, ok := interface{}(clientFor("maint", sf.url)).(registry.GovernanceRegistry)
	require.True(t, ok, "SkillForgeRegistry must implement registry.GovernanceRegistry")
	require.NoError(t, gov.Yank(ctx, vref, "e2e contract test"), "yank against live SkillForge failed")
	_, err = consReg.ResolveVerified(ctx, ref, pkgV1.Version)
	require.Error(t, err, "a yanked version must not resolve")
	require.True(t, errors.Is(err, registry.ErrNotEligible) || errors.Is(err, registry.ErrWithdrawn), "yanked: %v", err)
	require.NoError(t, gov.Deprecate(ctx, registry.SkillVersionRef{Namespace: namespace, Name: pkgV2.Name, Version: pkgV2.Version}, "e2e contract test cleanup"))
}

// packageFixture writes the fixture at the given version and packages it the way `skpm publish` does.
func packageFixture(t *testing.T, ctx context.Context, version string) *skill.PackageResult {
	t.Helper()
	res, err := skill.NewPackager().Package(ctx, writeE2ESkillFixture(t, version), t.TempDir())
	require.NoError(t, err)
	require.Equal(t, version, res.Version)
	return res
}

// writeE2ESkillFixture writes a minimal skill satisfying skpm's current SKILL.md versioning schema (see internal/skill/validator.go and
// sklib/spec/skill_md.go) to a temp directory and returns its path.
func writeE2ESkillFixture(t *testing.T, version string) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"SKILL.md": `---
name: e2e-fixture-skill
description: Cross-repo E2E contract test fixture.
version: "` + version + `"
since: "2026-01-01"
last_modified: "2026-01-01"
authors:
  - skpm-e2e
stability: stable
min_platform_version:
  codex: "unknown"
deprecated_since:
replaces:
supersedes: []
changelog:
  - version: "` + version + `"
    date: "2026-01-01"
    change: "Release ` + version + `"
---

# E2E Fixture Skill

Published by tests/integration/skillforge_e2e_test.go against a live
SkillForge instance.

## Changelog

### ` + version + ` - 2026-01-01

- Release ` + version + `.
`,
		"VERSION":      version,
		"CHANGELOG.md": "# Changelog\n\n## " + version + "\n\n- Release " + version + "\n",
		"README.md":    "# E2E Fixture Skill\n",
		"LICENSE":      "MIT\n",
		// namespace must match the registry namespace the fixture is published under: SkillForge rejects a manifest namespace that differs
		// from the URL namespace with 400 VALIDATION_FAILED.
		"skill.yaml": `name: e2e-fixture-skill
version: "` + version + `"
description: Cross-repo E2E contract test fixture.
namespace: e2e-test
compatible_with:
  - claude-code
  - gitlab-duo
`,
		// skill.NewPackager() validates with Strict:true, which requires a tests/ directory.
		"tests/smoke.md": "Placeholder test note for the E2E fixture skill.\n",
	}
	for name, content := range files {
		path := filepath.Join(dir, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
	}
	return dir
}
