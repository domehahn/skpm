package admission_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skpm/v2/internal/admission"
	"github.com/stretchr/testify/require"
)

// writeRaw signs the given payload bytes under payloadType with the root key and stores the DSSE envelope; it returns the digest of the payload.
func (e *registryEnv) writeRaw(payloadType string, payload []byte) string {
	sig := ed25519.Sign(e.rootPriv, []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(payload), payload)))
	env, _ := json.Marshal(map[string]any{"payloadType": payloadType, "payload": base64.StdEncoding.EncodeToString(payload),
		"signatures": []map[string]string{{"keyid": "root", "sig": base64.StdEncoding.EncodeToString(sig)}}})
	require.NoError(e.t, os.WriteFile(e.bundle, env, 0o600))
	sum := sha256.Sum256(payload)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (e *registryEnv) keyObj(pub ed25519.PublicKey, purpose, notBefore, notAfter string) map[string]any {
	k := map[string]any{"id": "k", "purpose": purpose, "algorithm": "ed25519", "public_key_pem": pemOf(e.t, pub)}
	if notBefore != "" {
		k["not_before"] = notBefore
	}
	if notAfter != "" {
		k["not_after"] = notAfter
	}
	return k
}

func (e *registryEnv) bundleMap(now time.Time, version int64, prev string, keys ...map[string]any) map[string]any {
	return map[string]any{"schema_version": "skgate.trust-registry/v1", "version": version, "previous_digest": prev,
		"issued_at": now.Add(-time.Hour).Format(time.RFC3339), "expires_at": now.Add(24 * time.Hour).Format(time.RFC3339), "trusted_keys": keys}
}

func (e *registryEnv) writeMap(m map[string]any) string {
	b, err := json.Marshal(m)
	require.NoError(e.t, err)
	return e.writeRaw(admission.TrustRegistryPayloadType, b)
}

// Every structural rule of a registry is enforced: a registry that breaks one is refused however validly the root signed it.
func TestTrustRegistryStructuralRules(t *testing.T) {
	now := time.Now()
	k1, _, _ := ed25519.GenerateKey(rand.Reader)
	fresh := func() (*registryEnv, map[string]any) {
		e := newRegistryEnv(t)
		return e, e.bundleMap(now, 1, "", e.keyObj(k1, "evidence-provider", "", ""))
	}
	type c struct {
		name string
		mut  func(e *registryEnv, m map[string]any)
		want string
	}
	for _, tc := range []c{
		{"another payload type", func(e *registryEnv, m map[string]any) { e.writeRaw("application/json", mustJSON(m)) }, "payloadType"},
		{"issued in the future", func(e *registryEnv, m map[string]any) {
			m["issued_at"] = now.Add(time.Hour).Format(time.RFC3339)
			m["expires_at"] = now.Add(48 * time.Hour).Format(time.RFC3339)
			e.writeMap(m)
		}, "future"},
		{"unknown schema", func(e *registryEnv, m map[string]any) {
			m["schema_version"] = "skgate.trust-registry/v2"
			e.writeMap(m)
		}, "unsupported"},
		{"version zero", func(e *registryEnv, m map[string]any) { m["version"] = 0; e.writeMap(m) }, "unsupported"},
		{"an unknown member", func(e *registryEnv, m map[string]any) { m["extra"] = 1; e.writeMap(m) }, "unknown field"},
		{"a duplicate member", func(e *registryEnv, m map[string]any) {
			raw := string(mustJSON(m))
			e.writeRaw(admission.TrustRegistryPayloadType, []byte(strings.Replace(raw, `"version":1`, `"version":1,"version":1`, 1)))
		}, "duplicate"},
		{"a genesis bundle that is not version 1", func(e *registryEnv, m map[string]any) { m["version"] = 2; e.writeMap(m) }, "genesis bundle must"},
		{"a genesis bundle with a predecessor", func(e *registryEnv, m map[string]any) {
			m["previous_digest"] = "sha256:" + strings.Repeat("a", 64)
			e.writeMap(m)
		}, "genesis bundle must"},
		{"only keys of another purpose", func(e *registryEnv, m map[string]any) {
			m["trusted_keys"] = []map[string]any{e.keyObj(k1, "builder", "", "")}
			e.writeMap(m)
		}, "no usable"},
		{"only an expired key", func(e *registryEnv, m map[string]any) {
			m["trusted_keys"] = []map[string]any{e.keyObj(k1, "evidence-provider", "", now.Add(-time.Hour).Format(time.RFC3339))}
			e.writeMap(m)
		}, "no usable"},
		{"only a not yet valid key", func(e *registryEnv, m map[string]any) {
			m["trusted_keys"] = []map[string]any{e.keyObj(k1, "evidence-provider", now.Add(time.Hour).Format(time.RFC3339), "")}
			e.writeMap(m)
		}, "no usable"},
	} {
		e, m := fresh()
		tc.mut(e, m)
		_, err := admission.LoadTrustRegistry(e.cfg(true), now)
		require.Error(t, err, tc.name)
		require.Contains(t, err.Error(), tc.want, tc.name)
	}
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

// Only evidence-provider keys inside their validity window are trusted; a builder key or an expired key next to a good one is not.
func TestTrustRegistryTrustsOnlyUsableEvidenceKeys(t *testing.T) {
	now := time.Now()
	e := newRegistryEnv(t)
	good, _, _ := ed25519.GenerateKey(rand.Reader)
	builder, _, _ := ed25519.GenerateKey(rand.Reader)
	expired, _, _ := ed25519.GenerateKey(rand.Reader)
	early, _, _ := ed25519.GenerateKey(rand.Reader)
	e.writeMap(e.bundleMap(now, 1, "",
		e.keyObj(good, "evidence-provider", now.Add(-time.Hour).Format(time.RFC3339), now.Add(time.Hour).Format(time.RFC3339)),
		e.keyObj(builder, "builder", "", ""),
		e.keyObj(expired, "evidence-provider", "", now.Add(-time.Minute).Format(time.RFC3339)),
		e.keyObj(early, "evidence-provider", now.Add(time.Minute).Format(time.RFC3339), "")))
	keys, err := admission.LoadTrustRegistry(e.cfg(true), now)
	require.NoError(t, err)
	require.Len(t, keys, 1)
	require.Contains(t, keys, admission.KeyID(good))
}

// An equal version that is not the installed bundle is a replacement attempt even when it chains to the installed digest, and --genesis never overwrites
// an installed state, not even for a valid next bundle.
func TestTrustRegistryEqualVersionAndGenesisOverState(t *testing.T) {
	now := time.Now()
	e := newRegistryEnv(t)
	k1, _, _ := ed25519.GenerateKey(rand.Reader)
	k2, _, _ := ed25519.GenerateKey(rand.Reader)
	d1 := e.writeMap(e.bundleMap(now, 1, "", e.keyObj(k1, "evidence-provider", "", "")))
	_, err := admission.LoadTrustRegistry(e.cfg(true), now)
	require.NoError(t, err)

	e.writeMap(e.bundleMap(now, 1, d1, e.keyObj(k2, "evidence-provider", "", ""))) // same version, other content, chained to the installed digest
	_, err = admission.LoadTrustRegistry(e.cfg(false), now)
	require.ErrorContains(t, err, "rollback refused")

	e.writeMap(e.bundleMap(now, 2, d1, e.keyObj(k2, "evidence-provider", "", ""))) // a valid next bundle, but with the genesis switch
	_, err = admission.LoadTrustRegistry(e.cfg(true), now)
	require.ErrorContains(t, err, "only valid when there is no trust state")
	// and without the switch it is accepted
	_, err = admission.LoadTrustRegistry(e.cfg(false), now)
	require.NoError(t, err)
}
