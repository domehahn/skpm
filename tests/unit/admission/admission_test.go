package admission_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skpm/v2/internal/admission"
	"github.com/domehahn/skpm/v2/tests/testutil/fakegate"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const hexDigest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

var subj = admission.Subject{Name: "demo", Version: "1.0.0", Source: "reg", Digest: hexDigest}

type staticEvidence struct {
	ev  json.RawMessage
	err error
}

func (s staticEvidence) Evidence(context.Context, admission.Subject) (json.RawMessage, error) {
	return s.ev, s.err
}

var goodEvidence = staticEvidence{ev: json.RawMessage(`{"payloadType":"` + admission.EvidencePayloadType + `","payload":"e30=","signatures":[{"keyid":"k","sig":"AA=="}]}`)}

func newGate(t *testing.T, g *fakegate.Gate, ev admission.EvidenceProvider) *admission.Gate {
	t.Helper()
	c, err := admission.NewClient(admission.Config{BaseURL: g.URL, Token: g.Token, Keys: g.Keys(), Timeout: 2 * time.Second})
	require.NoError(t, err)
	return &admission.Gate{Client: c, Evidence: ev, Environment: "production", RecordDir: t.TempDir()}
}

func TestAllowHappyPathAndRequestContract(t *testing.T) {
	g := fakegate.New(t)
	gate := newGate(t, g, goodEvidence)
	adm, err := gate.Admit(context.Background(), subj)
	require.NoError(t, err)
	assert.Equal(t, "dec-1", adm.DecisionID)
	assert.False(t, adm.Offline)
	require.Equal(t, 1, g.Count())
	assert.Equal(t, 1, g.Status(), "status endpoint is always consulted")
	assert.Equal(t, "Bearer "+g.Token, g.Requests[0].Auth)

	var req map[string]any
	require.NoError(t, json.Unmarshal(g.Requests[0].Body, &req))
	assert.Equal(t, "production", req["environment"])
	assert.Equal(t, map[string]any{"name": "demo", "version": "1.0.0", "digest": "sha256:" + hexDigest}, req["subject"])
	ev := req["evidence"].(map[string]any)
	assert.Equal(t, "sha256:"+hexDigest, ev["subject_digest"])
	assert.Contains(t, ev, "security_evidence")
	assert.NotContains(t, req, "package_digest", "legacy request fields are gone")
}

func TestTokenMissingIsRefused(t *testing.T) {
	g := fakegate.New(t)
	_, err := admission.NewClient(admission.Config{BaseURL: g.URL, Token: "  ", Keys: g.Keys()})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "token")
	_, err = admission.NewClient(admission.Config{BaseURL: g.URL, Token: "x", Keys: nil})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "trusted")
	_, err = admission.NewClient(admission.Config{BaseURL: "", Token: "x", Keys: g.Keys()})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not configured")
}

func TestWrongTokenIsRefusedAndNeverEchoed(t *testing.T) {
	g := fakegate.New(t)
	c, err := admission.NewClient(admission.Config{BaseURL: g.URL, Token: "wrong-secret-token-xyz", Keys: g.Keys()})
	require.NoError(t, err)
	gate := &admission.Gate{Client: c, Evidence: goodEvidence, Environment: "production"}
	_, err = gate.Admit(context.Background(), subj)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "HTTP 401")
	assert.NotContains(t, err.Error(), "wrong-secret-token-xyz")
}

func TestEnvConfiguration(t *testing.T) {
	g := fakegate.New(t)
	t.Setenv(admission.EnvURL, g.URL)
	t.Setenv(admission.EnvTrustedKeys, g.KeysFile(t))
	t.Setenv(admission.EnvToken, "")
	t.Setenv(admission.EnvTokenFile, "")

	_, err := admission.NewGateFromEnv("production", t.TempDir(), goodEvidence)
	require.Error(t, err, "no token configured")

	t.Setenv(admission.EnvTokenFile, g.TokenFile(t))
	gate, err := admission.NewGateFromEnv("production", t.TempDir(), goodEvidence)
	require.NoError(t, err)
	_, err = gate.Admit(context.Background(), subj)
	require.NoError(t, err)

	t.Setenv(admission.EnvTokenFile, "")
	t.Setenv(admission.EnvToken, g.Token)
	_, err = admission.NewGateFromEnv("production", t.TempDir(), goodEvidence)
	require.NoError(t, err)

	t.Setenv(admission.EnvTrustedKeys, "")
	_, err = admission.NewGateFromEnv("production", t.TempDir(), goodEvidence)
	require.Error(t, err, "no trusted keys")
	t.Setenv(admission.EnvTrustedKeys, g.KeysFile(t))

	t.Setenv(admission.EnvURL, "")
	_, err = admission.NewGateFromEnv("production", t.TempDir(), goodEvidence)
	require.Error(t, err, "no URL: formerly treated as allow")
	t.Setenv(admission.EnvURL, g.URL)

	t.Setenv(admission.EnvEnforceLegacy, "false")
	_, err = admission.NewGateFromEnv("production", t.TempDir(), goodEvidence)
	require.Error(t, err, "the non-enforcing mode no longer exists")
	assert.Contains(t, err.Error(), "removed")
	t.Setenv(admission.EnvEnforceLegacy, "true")
	_, err = admission.NewGateFromEnv("production", t.TempDir(), goodEvidence)
	require.NoError(t, err)
}

func TestLegacyFullEvaluateURLIsAccepted(t *testing.T) {
	g := fakegate.New(t)
	c, err := admission.NewClient(admission.Config{BaseURL: g.URL + "/api/v1/evaluate", Token: g.Token, Keys: g.Keys()})
	require.NoError(t, err)
	_, err = (&admission.Gate{Client: c, Evidence: goodEvidence, Environment: "production"}).Admit(context.Background(), subj)
	require.NoError(t, err)
}

func TestPlainHTTPToRemoteHostIsRefused(t *testing.T) {
	g := fakegate.New(t)
	_, err := admission.NewClient(admission.Config{BaseURL: "http://skgate.example.com", Token: "x", Keys: g.Keys()})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "https")
}

func TestRedirectIsNotFollowedAndTokenNotLeaked(t *testing.T) {
	var leaked string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked = r.Header.Get("Authorization") }))
	defer other.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/x", http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	g := fakegate.New(t)
	c, err := admission.NewClient(admission.Config{BaseURL: redir.URL, Token: g.Token, Keys: g.Keys()})
	require.NoError(t, err)
	_, err = (&admission.Gate{Client: c, Evidence: goodEvidence, Environment: "production"}).Admit(context.Background(), subj)
	require.Error(t, err)
	assert.Empty(t, leaked)
}

func TestTimeoutFailsClosed(t *testing.T) {
	g := fakegate.New(t)
	g.EvaluateHook = func(w http.ResponseWriter) bool { time.Sleep(600 * time.Millisecond); return false }
	c, err := admission.NewClient(admission.Config{BaseURL: g.URL, Token: g.Token, Keys: g.Keys(), Timeout: 150 * time.Millisecond})
	require.NoError(t, err)
	_, err = (&admission.Gate{Client: c, Evidence: goodEvidence, Environment: "production"}).Admit(context.Background(), subj)
	require.Error(t, err)
	assert.True(t, errors.Is(err, admission.ErrUnavailable))
}

func TestConnectionRefusedFailsClosed(t *testing.T) {
	g := fakegate.New(t)
	url := g.URL
	g.Close()
	c, err := admission.NewClient(admission.Config{BaseURL: url, Token: g.Token, Keys: g.Keys(), Timeout: time.Second})
	require.NoError(t, err)
	_, err = (&admission.Gate{Client: c, Evidence: goodEvidence, Environment: "production"}).Admit(context.Background(), subj)
	require.Error(t, err)
	assert.True(t, errors.Is(err, admission.ErrUnavailable))
}

func TestHTTPErrorsFailClosed(t *testing.T) {
	for _, code := range []int{301, 400, 401, 403, 404, 429, 500, 502, 503} {
		g := fakegate.New(t)
		code := code
		g.EvaluateHook = func(w http.ResponseWriter) bool {
			w.WriteHeader(code)
			_, _ = w.Write([]byte(`{"decision":"ALLOW"}`))
			return true
		}
		_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
		require.Error(t, err, "HTTP %d", code)
	}
}

func TestNon200WithAllowBodyIsNotAllow(t *testing.T) {
	g := fakegate.New(t)
	g.EvaluateHook = func(w http.ResponseWriter) bool {
		w.WriteHeader(202)
		_, _ = w.Write([]byte(`{"decision":"ALLOW"}`))
		return true
	}
	_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
	require.Error(t, err)
}

func TestInvalidJSONFailsClosed(t *testing.T) {
	for name, body := range map[string]string{
		"garbage":          `<html>`,
		"empty":            ``,
		"trailing":         `{"decision":"DENY"} {"x":1}`,
		"unknown-field":    ``, // filled below via Outer hook
		"duplicate-member": `{"decision":"ALLOW","decision":"DENY"}`,
	} {
		g := fakegate.New(t)
		if name == "unknown-field" {
			g.Outer = func(o map[string]any) { o["surprise"] = true }
		} else {
			body := body
			g.EvaluateHook = func(w http.ResponseWriter) bool { _, _ = w.Write([]byte(body)); return true }
		}
		_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), "is not valid", name)
	}
}

func TestUnknownAndLegacyDecisionValuesAreRefused(t *testing.T) {
	for _, d := range []string{"MAYBE", "allow", "NONE", "REVIEW", "REASSESS", "ALLOW "} {
		g := fakegate.New(t)
		g.OuterDecision = d
		_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
		require.Error(t, err, "decision %q", d)
		assert.Contains(t, err.Error(), "unknown decision", "decision %q", d)
		var refused *admission.RefusedError
		assert.False(t, errors.As(err, &refused), "an unknown value is an error, not a policy refusal: %q", d)
	}
}

func TestNonAllowDecisionsRefuse(t *testing.T) {
	for _, d := range []string{"DENY", "REVIEW_REQUIRED", "REASSESS_REQUIRED"} {
		g := fakegate.New(t)
		g.OuterDecision = d
		_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
		var refused *admission.RefusedError
		require.True(t, errors.As(err, &refused), d)
		assert.Contains(t, err.Error(), d)
		assert.Equal(t, 0, g.Status(), "no status check for a refusal")
	}
}

func TestUnsignedAllowIsRefused(t *testing.T) {
	g := fakegate.New(t)
	g.OmitSigned = true
	_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsigned")
}

func TestSignatureChecks(t *testing.T) {
	_, other := fakegate.New(t), fakegate.New(t)

	t.Run("signed by an untrusted key", func(t *testing.T) {
		g := fakegate.New(t)
		g.SignWith = other.Priv
		_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "signature")
	})
	t.Run("payload altered after signing", func(t *testing.T) {
		g := fakegate.New(t)
		g.Outer = func(o map[string]any) {
			env := o["signed_decision"].(map[string]any)
			p := env["payload"].(string)
			env["payload"] = p[:len(p)-6] + "AAAAAA"
		}
		_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
		require.Error(t, err)
	})
	t.Run("wrong payloadType", func(t *testing.T) {
		g := fakegate.New(t)
		g.EnvelopeType = "application/json"
		_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
		require.Error(t, err)
	})
	t.Run("unknown key id in the envelope", func(t *testing.T) {
		g := fakegate.New(t)
		g.Outer = func(o map[string]any) {
			o["signed_decision"].(map[string]any)["signatures"].([]map[string]string)[0]["keyid"] = "sha256:" + strings.Repeat("0", 64)
		}
		_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
		require.Error(t, err)
	})
	t.Run("unknown member in the signed payload", func(t *testing.T) {
		g := fakegate.New(t)
		g.Payload = func(p map[string]any) { p["extra"] = 1 }
		_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
		require.Error(t, err)
	})
	t.Run("duplicate member in the signed payload", func(t *testing.T) {
		g := fakegate.New(t)
		g.RawPayload = func(raw []byte) []byte {
			return []byte(strings.Replace(string(raw), `"decision":"ALLOW"`, `"decision":"ALLOW","decision":"ALLOW"`, 1))
		}
		_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "duplicate")
	})
}

func TestBindingAndValidityChecks(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	cases := map[string]func(p map[string]any){
		"wrong digest":      func(p map[string]any) { p["artifact_digest"] = "sha256:" + strings.Repeat("b", 64) },
		"wrong environment": func(p map[string]any) { p["environment"] = "development" },
		"expired": func(p map[string]any) {
			p["issued_at"] = now.Add(-48 * time.Hour).Format(time.RFC3339)
			p["expires_at"] = now.Add(-time.Hour).Format(time.RFC3339)
		},
		"issued in future":    func(p map[string]any) { p["issued_at"] = now.Add(2 * time.Hour).Format(time.RFC3339) },
		"lifetime over 7d":    func(p map[string]any) { p["expires_at"] = now.Add(8 * 24 * time.Hour).Format(time.RFC3339) },
		"wrong audience":      func(p map[string]any) { p["audience"] = "other" },
		"wrong schema":        func(p map[string]any) { p["schema_version"] = "skgate.decision/v2" },
		"payload not ALLOW":   func(p map[string]any) { p["decision"] = "DENY" },
		"bad expiry format":   func(p map[string]any) { p["expires_at"] = "tomorrow" },
		"decision id differs": func(p map[string]any) { p["decision_id"] = "someone-elses" },
		"runtime policy digest differs": func(p map[string]any) {
			p["runtime_policy"].(map[string]any)["artifact_digest"] = "sha256:" + strings.Repeat("c", 64)
		},
	}
	for name, mut := range cases {
		g := fakegate.New(t)
		g.Payload = mut
		_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
		require.Error(t, err, name)
	}
}

func TestMissingEvidenceIsRefused(t *testing.T) {
	g := fakegate.New(t)
	for _, ev := range []admission.EvidenceProvider{
		staticEvidence{err: admission.ErrNoEvidence},
		staticEvidence{ev: nil},
		admission.DirEvidence{Dir: t.TempDir()},
		admission.DirEvidence{},
	} {
		_, err := newGate(t, g, ev).Admit(context.Background(), subj)
		require.Error(t, err)
	}
	assert.Equal(t, 0, g.Count(), "skgate is never asked without evidence")
}

func TestUnpinnedDigestIsRefused(t *testing.T) {
	g := fakegate.New(t)
	for _, d := range []string{"", "abc", strings.ToUpper(hexDigest), "sha256:" + hexDigest} {
		s := subj
		s.Digest = d
		_, err := newGate(t, g, goodEvidence).Admit(context.Background(), s)
		require.Error(t, err, d)
	}
	assert.Equal(t, 0, g.Count())
}

func TestStatusChecks(t *testing.T) {
	t.Run("revoked", func(t *testing.T) {
		g := fakegate.New(t)
		g.StatusKind = "revoked"
		_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
		var refused *admission.RefusedError
		require.True(t, errors.As(err, &refused))
		assert.True(t, refused.Revoked)
	})
	for _, kind := range []string{"quarantined", "expired", "not-allow", "unknown", "surprising"} {
		kind := kind
		t.Run(kind, func(t *testing.T) {
			g := fakegate.New(t)
			g.StatusKind = kind
			_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
			require.Error(t, err)
		})
	}
	t.Run("valid flag false", func(t *testing.T) {
		g := fakegate.New(t)
		g.StatusMutate = func(st map[string]any) { st["valid"] = false }
		_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
		require.Error(t, err)
	})
	t.Run("status for another digest", func(t *testing.T) {
		g := fakegate.New(t)
		g.StatusMutate = func(st map[string]any) { st["artifact_digest"] = "sha256:" + strings.Repeat("d", 64) }
		_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
		require.Error(t, err)
	})
	t.Run("status for another environment", func(t *testing.T) {
		g := fakegate.New(t)
		g.StatusMutate = func(st map[string]any) { st["environment"] = "development" }
		_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
		require.Error(t, err)
	})
	t.Run("status for another decision", func(t *testing.T) {
		g := fakegate.New(t)
		g.StatusMutate = func(st map[string]any) { st["decision_id"] = "other" }
		_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
		require.Error(t, err)
	})
	t.Run("status unknown member", func(t *testing.T) {
		g := fakegate.New(t)
		g.StatusMutate = func(st map[string]any) { st["extra"] = 1 }
		_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
		require.Error(t, err)
	})
	t.Run("status answer bound to another nonce (replay)", func(t *testing.T) {
		g := fakegate.New(t)
		g.StatusMutate = func(st map[string]any) { st["nonce"] = strings.Repeat("a", 32) }
		_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
		require.ErrorContains(t, err, "nonce")
	})
	t.Run("stale status answer", func(t *testing.T) {
		g := fakegate.New(t)
		g.StatusMutate = func(st map[string]any) {
			old := time.Now().UTC().Add(-10 * time.Minute)
			st["issued_at"], st["expires_at"] = old.Format(time.RFC3339), old.Add(30*time.Second).Format(time.RFC3339)
		}
		_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
		require.ErrorContains(t, err, "freshness")
	})
	t.Run("unsigned status answer", func(t *testing.T) {
		g := fakegate.New(t)
		g.StatusHook = func(w http.ResponseWriter) bool {
			_, _ = w.Write([]byte(`{"decision_id":"dec-1","status":"valid","valid":true,"checked_at":"2026-01-01T00:00:00Z"}`))
			return true
		}
		_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
		require.ErrorContains(t, err, "not signed")
	})
	t.Run("status 503 and timeout", func(t *testing.T) {
		g := fakegate.New(t)
		g.StatusHook = func(w http.ResponseWriter) bool { w.WriteHeader(503); return true }
		_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
		require.Error(t, err)
	})
}

// ---- offline max-age policy for previously admitted (cached) packages ----

func offlineGate(t *testing.T, g *fakegate.Gate, maxAge time.Duration, clock *time.Time) *admission.Gate {
	gate := newGate(t, g, goodEvidence)
	gate.OfflineMaxAge = maxAge
	gate.Now = func() time.Time { return *clock }
	return gate
}

func TestOfflineFallback(t *testing.T) {
	now := time.Now()
	g := fakegate.New(t)
	gate := offlineGate(t, g, time.Hour, &now)
	_, err := gate.Admit(context.Background(), subj)
	require.NoError(t, err)

	g.EvaluateHook = func(w http.ResponseWriter) bool { // simulate an outage: hijack and drop the connection
		hj := w.(http.Hijacker)
		c, _, _ := hj.Hijack()
		_ = c.Close()
		return true
	}

	t.Run("within max age", func(t *testing.T) {
		now = time.Now().Add(30 * time.Minute)
		adm, err := gate.Admit(context.Background(), subj)
		require.NoError(t, err)
		assert.True(t, adm.Offline)
	})
	t.Run("max age exceeded", func(t *testing.T) {
		now = time.Now().Add(2 * time.Hour)
		_, err := gate.Admit(context.Background(), subj)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "offline")
	})
	t.Run("decision expired", func(t *testing.T) {
		now = time.Now().Add(25 * time.Hour)
		gate.OfflineMaxAge = 100 * time.Hour
		_, err := gate.Admit(context.Background(), subj)
		require.Error(t, err)
	})
	t.Run("another digest has no record", func(t *testing.T) {
		now = time.Now()
		gate.OfflineMaxAge = time.Hour
		s := subj
		s.Digest = strings.Repeat("9", 64)
		_, err := gate.Admit(context.Background(), s)
		require.Error(t, err)
	})
	t.Run("another environment has no record", func(t *testing.T) {
		now = time.Now()
		other := *gate
		other.Environment = "staging"
		_, err := other.Admit(context.Background(), subj)
		require.Error(t, err)
	})
}

func TestOfflineDisabledByDefault(t *testing.T) {
	g := fakegate.New(t)
	gate := newGate(t, g, goodEvidence)
	_, err := gate.Admit(context.Background(), subj)
	require.NoError(t, err)
	g.EvaluateHook = func(w http.ResponseWriter) bool { c, _, _ := w.(http.Hijacker).Hijack(); _ = c.Close(); return true }
	_, err = gate.Admit(context.Background(), subj)
	require.Error(t, err)
}

func TestOfflineNeverBypassesRefusals(t *testing.T) {
	now := time.Now()
	g := fakegate.New(t)
	gate := offlineGate(t, g, time.Hour, &now)
	_, err := gate.Admit(context.Background(), subj)
	require.NoError(t, err)

	// A later denial or an HTTP error is final: only transport failures may use the record.
	g.EvaluateHook = func(w http.ResponseWriter) bool { w.WriteHeader(500); return true }
	_, err = gate.Admit(context.Background(), subj)
	require.Error(t, err)

	// Revocation removes the record, so a following outage cannot resurrect the decision.
	g.EvaluateHook = nil
	g.StatusKind = "revoked"
	_, err = gate.Admit(context.Background(), subj)
	require.Error(t, err)
	g.StatusKind = ""
	g.EvaluateHook = func(w http.ResponseWriter) bool { c, _, _ := w.(http.Hijacker).Hijack(); _ = c.Close(); return true }
	_, err = gate.Admit(context.Background(), subj)
	require.Error(t, err, "revoked artifact must not be served from the offline record")
}

func TestDevBypass(t *testing.T) {
	var warned string
	b, err := admission.NewDevBypass("development", func(m string) { warned = m })
	require.NoError(t, err)
	adm, err := b.Admit(context.Background(), subj)
	require.NoError(t, err)
	assert.True(t, adm.Bypassed)
	assert.Contains(t, warned, "WARNING")

	_, err = admission.NewDevBypass("production", nil)
	require.Error(t, err)
	_, err = admission.NewDevBypass("PROD", nil)
	require.Error(t, err)
	t.Setenv(admission.EnvEnvironment, "production")
	_, err = admission.NewDevBypass("", nil)
	require.Error(t, err, "omitting --environment must not dodge the production refusal")
	_, err = admission.NewDevBypass("development", nil)
	require.Error(t, err, "SKPM_ENVIRONMENT=production wins over a development flag")
}

func TestEvidenceEnvelopeValidation(t *testing.T) {
	assert.NoError(t, admission.ValidateEvidenceEnvelope(goodEvidence.ev))
	for _, bad := range []string{
		`{}`, `not json`,
		`{"payloadType":"text/plain","payload":"e30=","signatures":[{"keyid":"k","sig":"AA=="}]}`,
		`{"payloadType":"` + admission.EvidencePayloadType + `","payload":"e30=","signatures":[]}`,
		`{"payloadType":"` + admission.EvidencePayloadType + `","payload":"e30=","signatures":[{"keyid":"k","sig":"AA=="}],"status":"passed"}`,
	} {
		assert.Error(t, admission.ValidateEvidenceEnvelope([]byte(bad)), bad)
	}
}

func TestOutcomeOfEvaluateIsBoundToRequestedSubject(t *testing.T) {
	g := fakegate.New(t)
	g.Outer = func(o map[string]any) {
		o["subject"].(map[string]string)["digest"] = "sha256:" + strings.Repeat("b", 64)
	}
	_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "subject digest")
}

func TestExpectBindsDigestAndEnvironment(t *testing.T) {
	g := fakegate.New(t)
	var env admission.Envelope
	g.Outer = nil
	gate := newGate(t, g, goodEvidence)
	gate.OfflineMaxAge = time.Hour
	_, err := gate.Admit(context.Background(), subj)
	require.NoError(t, err)
	// reuse the real signed envelope the fake issued
	var req map[string]any
	require.NoError(t, json.Unmarshal(g.Requests[0].Body, &req))
	c, _ := admission.NewClient(admission.Config{BaseURL: g.URL, Token: g.Token, Keys: g.Keys()})
	_ = c
	// fetch a decision directly to inspect it
	g.Outer = func(o map[string]any) {
		b, _ := json.Marshal(o["signed_decision"])
		_ = json.Unmarshal(b, &env)
	}
	_, err = gate.Admit(context.Background(), subj)
	require.NoError(t, err)
	p, err := admission.VerifyDecision(env, g.Keys(), time.Now())
	require.NoError(t, err)
	require.NoError(t, p.Expect("sha256:"+hexDigest, "production"))
	require.Error(t, p.Expect("sha256:"+strings.Repeat("b", 64), "production"))
	require.Error(t, p.Expect("sha256:"+hexDigest, "development"))
}

func TestOfflineRecordIsBoundToDigest(t *testing.T) {
	now := time.Now()
	g := fakegate.New(t)
	gate := offlineGate(t, g, time.Hour, &now)
	_, err := gate.Admit(context.Background(), subj)
	require.NoError(t, err)
	// copy the record of digest A to the file name of digest B
	other := subj
	other.Digest = strings.Repeat("9", 64)
	src := filepath.Join(gate.RecordDir, subj.Digest+".production.json")
	data, err := os.ReadFile(src)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(gate.RecordDir, other.Digest+".production.json"), data, 0o600))
	g.EvaluateHook = func(w http.ResponseWriter) bool { c, _, _ := w.(http.Hijacker).Hijack(); _ = c.Close(); return true }
	_, err = gate.Admit(context.Background(), other)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "bound to artifact")
}

func TestOfflineDisabledEvenWithExistingRecord(t *testing.T) {
	now := time.Now()
	g := fakegate.New(t)
	gate := offlineGate(t, g, time.Hour, &now)
	_, err := gate.Admit(context.Background(), subj)
	require.NoError(t, err)
	gate.OfflineMaxAge = 0
	g.EvaluateHook = func(w http.ResponseWriter) bool { c, _, _ := w.(http.Hijacker).Hijack(); _ = c.Close(); return true }
	_, err = gate.Admit(context.Background(), subj)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "offline fallback", "no fallback may even be attempted")
}

// ---- tree digest binding (skgate S-18): the decision binds what skrun runs, the archive stays the admission key ----

func treeEvidence(tree string) staticEvidence {
	payload := base64.StdEncoding.EncodeToString([]byte(`{"subject":{"digest":"sha256:` + hexDigest + `","tree_digest":"` + tree + `"}}`))
	return staticEvidence{ev: json.RawMessage(`{"payloadType":"` + admission.EvidencePayloadType + `","payload":"` + payload + `","signatures":[{"keyid":"k","sig":"AA=="}]}`)}
}

func TestDecisionBindsTheSignedTreeDigest(t *testing.T) {
	tree := "sha256:" + strings.Repeat("c", 64)
	bind := func(artifact, pkg string) func(map[string]any) {
		return func(p map[string]any) {
			p["artifact_digest"] = artifact
			if pkg != "" {
				p["package_digest"] = pkg
			}
			p["runtime_policy"].(map[string]any)["artifact_digest"] = artifact
		}
	}
	archive := "sha256:" + hexDigest
	t.Run("tree-bound decision naming the archive is admitted", func(t *testing.T) {
		g := fakegate.New(t)
		g.Payload = bind(tree, archive)
		_, err := newGate(t, g, treeEvidence(tree)).Admit(context.Background(), subj)
		require.NoError(t, err)
	})
	t.Run("evidence maps the archive to a tree but the decision is bound to the archive only", func(t *testing.T) {
		g := fakegate.New(t)
		_, err := newGate(t, g, treeEvidence(tree)).Admit(context.Background(), subj)
		require.ErrorContains(t, err, "tree")
	})
	t.Run("decision binds another tree than the signed evidence", func(t *testing.T) {
		g := fakegate.New(t)
		g.Payload = bind("sha256:"+strings.Repeat("d", 64), archive)
		_, err := newGate(t, g, treeEvidence(tree)).Admit(context.Background(), subj)
		require.ErrorContains(t, err, "tree")
	})
	t.Run("decision names a package digest but the evidence has no tree digest", func(t *testing.T) {
		g := fakegate.New(t)
		g.Payload = bind(tree, archive)
		_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
		require.ErrorContains(t, err, "tree digest")
	})
	t.Run("decision for another package digest", func(t *testing.T) {
		g := fakegate.New(t)
		g.Payload = bind(tree, "sha256:"+strings.Repeat("e", 64))
		_, err := newGate(t, g, treeEvidence(tree)).Admit(context.Background(), subj)
		require.Error(t, err)
	})
}
