// Package fakegate is a real HTTP server speaking skgate's admission API (request shape, bearer auth, Decision Contract v1 Ed25519 DSSE,
// status endpoint). It is test infrastructure: it lets the client be tested against signed decisions and every failure mode.
package fakegate

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/domehahn/skpm/v2/internal/admission"
)

const PayloadType = "application/vnd.skgate.decision.v1+json"

type Seen struct {
	Auth string
	Body []byte
}

type Gate struct {
	*httptest.Server
	Pub   ed25519.PublicKey
	Priv  ed25519.PrivateKey
	Token string

	mu          sync.Mutex
	Requests    []Seen
	StatusCalls int
	seq         int

	// Behaviour knobs (set before use, or under the test's own control).
	OuterDecision string                           // default ALLOW
	OmitSigned    bool                             // ALLOW without signed_decision
	SignWith      ed25519.PrivateKey               // default Priv
	Payload       func(p map[string]any)           // mutate the signed payload before signing
	RawPayload    func(raw []byte) []byte          // mutate raw payload bytes before signing
	Outer         func(o map[string]any)           // mutate the outer response
	EvaluateHook  func(w http.ResponseWriter) bool // return true if the hook wrote the response
	StatusKind    string                           // default valid
	StatusHook    func(w http.ResponseWriter) bool // return true if handled
	StatusMutate  func(st map[string]any)          // mutate the status body
	EnvelopeType  string                           // override payloadType of the signed envelope
	// TreeDigest binds the decision to an unpacked tree (artifact_digest = TreeDigest, package_digest = the requested archive digest), as
	// skgate does when the signed evidence carries subject.tree_digest.
	TreeDigest string
	// Additive adds the unsigned members newer skgate versions send (tenant, evaluation_check, approval_digests, approver_key_ids,
	// evidence_key_id, evaluation_record_digest).
	Additive bool
	// V11 adds signed_decision_v1_1 (Decision Contract v1.1) with production = V11Production; V11Payload mutates its payload before signing.
	V11           bool
	V11Production bool
	V11Payload    func(p map[string]any)
	V11Outer      func(env map[string]any) // mutate the v1.1 envelope after signing
}

func New(t testing.TB) *Gate {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	g := &Gate{Pub: pub, Priv: priv, Token: "test-token-0123456789abcdef"}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/evaluate", g.evaluate)
	mux.HandleFunc("GET /api/v1/decisions/{id}/status", g.status)
	g.Server = httptest.NewServer(mux)
	t.Cleanup(g.Server.Close)
	return g
}

// KeysFile writes the trusted key file (hex public key) and returns its path.
func (g *Gate) KeysFile(t testing.TB) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "trusted.pub")
	if err := os.WriteFile(p, []byte("# skgate decision key\n"+hex.EncodeToString(g.Pub)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func (g *Gate) TokenFile(t testing.TB) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(p, []byte(g.Token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func (g *Gate) Keys() admission.TrustedKeys {
	return admission.TrustedKeys{admission.KeyID(g.Pub): g.Pub}
}

func (g *Gate) Count() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.Requests)
}

func (g *Gate) Status() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.StatusCalls
}

func pae(t string, p []byte) []byte {
	return []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(t), t, len(p), p))
}

func (g *Gate) evaluate(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	g.mu.Lock()
	g.Requests = append(g.Requests, Seen{Auth: r.Header.Get("Authorization"), Body: body})
	g.seq++
	id := fmt.Sprintf("dec-%d", g.seq)
	g.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+g.Token {
		w.WriteHeader(401)
		_, _ = w.Write([]byte(`{"code":"SKGATE-UNAUTHORIZED"}`))
		return
	}
	if g.EvaluateHook != nil && g.EvaluateHook(w) {
		return
	}
	// strict decode like skgate's decodeStrict
	var req struct {
		Subject struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Digest  string `json:"digest"`
		} `json:"subject"`
		Environment string `json:"environment"`
		Evidence    struct {
			SubjectDigest      string          `json:"subject_digest"`
			SecurityEvidence   json.RawMessage `json:"security_evidence"`
			DSSEEnvelope       json.RawMessage `json:"dsse_envelope,omitempty"`
			VerifiedEvaluation json.RawMessage `json:"verified_evaluation,omitempty"`
		} `json:"evidence"`
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"code":"SKGATE-REQUEST-INVALID","message":"` + strings.ReplaceAll(err.Error(), `"`, "'") + `"}`))
		return
	}
	now := time.Now().UTC().Truncate(time.Second)
	decision := g.OuterDecision
	if decision == "" {
		decision = "ALLOW"
	}
	p := map[string]any{
		"schema_version": "skgate.decision/v1", "decision_id": id, "decision": "ALLOW", "environment": req.Environment,
		"audience": "skrun", "artifact_digest": req.Subject.Digest, "policy_name": "p", "policy_digest": "sha256:" + strings.Repeat("1", 64),
		"evidence_digest": "sha256:" + strings.Repeat("e", 64),
		"issued_at":       now.Format(time.RFC3339), "expires_at": now.Add(24 * time.Hour).Format(time.RFC3339),
		"issued_by": "skgate-test", "key_id": admission.KeyID(g.Pub),
		"runtime_policy": map[string]any{
			"schema_version": "1.0.0", "artifact_digest": req.Subject.Digest, "allowed_commands": []string{}, "allowed_secrets": []string{},
			"allow_workspace_write": false, "allow_network": false, "timeout_seconds": 60, "max_output_bytes": 1048576,
		},
	}
	if g.TreeDigest != "" {
		p["artifact_digest"] = g.TreeDigest
		p["package_digest"] = req.Subject.Digest
		p["runtime_policy"].(map[string]any)["artifact_digest"] = g.TreeDigest
	}
	if g.Payload != nil {
		g.Payload(p)
	}
	raw, _ := json.Marshal(p)
	if g.RawPayload != nil {
		raw = g.RawPayload(raw)
	}
	key := g.SignWith
	if key == nil {
		key = g.Priv
	}
	ptype := PayloadType
	if g.EnvelopeType != "" {
		ptype = g.EnvelopeType
	}
	sig := ed25519.Sign(key, pae(ptype, raw))
	env := map[string]any{"payloadType": ptype, "payload": base64.StdEncoding.EncodeToString(raw),
		"signatures": []map[string]string{{"keyid": admission.KeyID(g.Pub), "sig": base64.StdEncoding.EncodeToString(sig)}}}
	outer := map[string]any{
		"schema_version": "1.0.0", "decision_id": id, "decision": decision,
		"subject":     map[string]string{"name": req.Subject.Name, "version": req.Subject.Version, "digest": req.Subject.Digest},
		"environment": req.Environment, "policy_name": "p", "policy_digest": "sha256:" + strings.Repeat("1", 64),
		"evaluated_at": now.Format(time.RFC3339), "expires_at": now.Add(24 * time.Hour).Format(time.RFC3339),
		"issuer": "skgate-test", "key_id": admission.KeyID(g.Pub), "requested_by": "token:test", "evidence_source": "signed",
		"reasons": []map[string]string{},
	}
	if decision == "ALLOW" && !g.OmitSigned {
		outer["signed_decision"] = env
		outer["runtime_policy"] = p["runtime_policy"]
	}
	if decision != "ALLOW" {
		outer["reasons"] = []map[string]string{{"code": "SKGATE-TEST", "message": "refused by test"}}
	}
	if g.TreeDigest != "" {
		outer["tree_digest"] = g.TreeDigest
	}
	if g.Additive {
		outer["tenant"] = "acme"
		outer["evaluation_check"] = "executed"
		outer["evaluation_record_digest"] = "sha256:" + strings.Repeat("3", 64)
		outer["approval_digests"] = []string{"sha256:" + strings.Repeat("4", 64)}
		outer["approver_key_ids"] = []string{"sha256:" + strings.Repeat("5", 64)}
		outer["evidence_key_id"] = "sha256:" + strings.Repeat("6", 64)
	}
	if g.V11 && decision == "ALLOW" && !g.OmitSigned {
		p11 := map[string]any{}
		for k, v := range p {
			p11[k] = v
		}
		p11["schema_version"] = "skgate.decision/v1.1"
		p11["production"] = g.V11Production
		p11["gate_id"] = "test-gate"
		p11["key_custody"] = "memory"
		if g.V11Payload != nil {
			g.V11Payload(p11)
		}
		raw11, _ := json.Marshal(p11)
		const ptype11 = "application/vnd.skgate.decision.v1.1+json"
		sig11 := ed25519.Sign(key, pae(ptype11, raw11))
		env11 := map[string]any{"payloadType": ptype11, "payload": base64.StdEncoding.EncodeToString(raw11),
			"signatures": []map[string]string{{"keyid": admission.KeyID(g.Pub), "sig": base64.StdEncoding.EncodeToString(sig11)}}}
		if g.V11Outer != nil {
			g.V11Outer(env11)
		}
		outer["signed_decision_v1_1"] = env11
	}
	if g.Outer != nil {
		g.Outer(outer)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(outer)
}

func (g *Gate) status(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	g.StatusCalls++
	g.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+g.Token {
		w.WriteHeader(401)
		return
	}
	if g.StatusHook != nil && g.StatusHook(w) {
		return
	}
	g.mu.Lock()
	var last Seen
	if len(g.Requests) > 0 {
		last = g.Requests[len(g.Requests)-1]
	}
	g.mu.Unlock()
	var req struct {
		Subject     struct{ Digest string } `json:"subject"`
		Environment string                  `json:"environment"`
	}
	_ = json.Unmarshal(last.Body, &req)
	nonce := r.URL.Query().Get("nonce")
	if len(nonce) < 16 || len(nonce) > 128 {
		w.WriteHeader(400)
		return
	}
	kind := g.StatusKind
	if kind == "" {
		kind = "valid"
	}
	now := time.Now().UTC().Truncate(time.Second)
	st := map[string]any{"schema_version": "skgate.status/v1", "decision_id": r.PathValue("id"), "status": kind, "valid": kind == "valid",
		"artifact_digest": req.Subject.Digest, "environment": req.Environment, "nonce": nonce,
		"issued_at": now.Format(time.RFC3339), "expires_at": now.Add(30 * time.Second).Format(time.RFC3339),
		"issued_by": "skgate-test", "key_id": admission.KeyID(g.Pub)}
	if g.StatusMutate != nil {
		g.StatusMutate(st)
	}
	raw, _ := json.Marshal(st)
	const ptype = "application/vnd.skgate.status.v1+json"
	sig := ed25519.Sign(g.Priv, pae(ptype, raw))
	env := map[string]any{"payloadType": ptype, "payload": base64.StdEncoding.EncodeToString(raw),
		"signatures": []map[string]string{{"keyid": admission.KeyID(g.Pub), "sig": base64.StdEncoding.EncodeToString(sig)}}}
	if kind == "unknown" {
		w.WriteHeader(404)
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"decision_id": r.PathValue("id"), "status": kind, "valid": kind == "valid", "checked_at": now.Format(time.RFC3339), "signed_status": env})
}
