package admission_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/domehahn/skpm/v2/internal/admission"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var forgeNow = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

type forgeEv struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
	keys admission.TrustedKeys
}

func newForgeEv(t *testing.T) *forgeEv {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	return &forgeEv{pub: pub, priv: priv, keys: admission.TrustedKeys{admission.KeyID(pub): pub}}
}

func (f *forgeEv) envelope(payloadType, subject string, issued, expires time.Time) ([]byte, string) {
	payload, _ := json.Marshal(map[string]any{"subject": map[string]any{"digest": subject},
		"issued_at": issued.Format(time.RFC3339), "expires_at": expires.Format(time.RFC3339)})
	pae := []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(payload), payload))
	env, _ := json.Marshal(map[string]any{"payloadType": payloadType, "payload": base64.StdEncoding.EncodeToString(payload),
		"signatures": []map[string]string{{"keyid": admission.KeyID(f.pub), "sig": base64.StdEncoding.EncodeToString(ed25519.Sign(f.priv, pae))}}})
	sum := sha256.Sum256(env)
	return env, "sha256:" + hex.EncodeToString(sum[:])
}

func TestVerifyEvidenceDeliveryAcceptsOnlyBoundSignedFreshEvidence(t *testing.T) {
	f := newForgeEv(t)
	pin := hex.EncodeToString(make([]byte, 32))
	good, digest := f.envelope(admission.EvidencePayloadType, "sha256:"+pin, forgeNow.Add(-time.Hour), forgeNow.Add(time.Hour))
	require.NoError(t, admission.VerifyEvidenceDelivery(good, digest, pin, f.keys, forgeNow))

	t.Run("bytes that do not hash to the announced digest (replaced evidence)", func(t *testing.T) {
		other, _ := f.envelope(admission.EvidencePayloadType, "sha256:"+pin, forgeNow.Add(-2*time.Hour), forgeNow.Add(time.Hour))
		assert.ErrorContains(t, admission.VerifyEvidenceDelivery(other, digest, pin, f.keys, forgeNow), "announced")
	})
	t.Run("announced digest of other bytes", func(t *testing.T) {
		assert.Error(t, admission.VerifyEvidenceDelivery(good, "sha256:"+hex.EncodeToString(make([]byte, 32)), pin, f.keys, forgeNow))
	})
	t.Run("signature by an untrusted key", func(t *testing.T) {
		rogue := newForgeEv(t)
		env, d := rogue.envelope(admission.EvidencePayloadType, "sha256:"+pin, forgeNow.Add(-time.Hour), forgeNow.Add(time.Hour))
		assert.ErrorContains(t, admission.VerifyEvidenceDelivery(env, d, pin, f.keys, forgeNow), "trusted evidence key")
	})
	t.Run("tampered signature", func(t *testing.T) {
		var m map[string]any
		require.NoError(t, json.Unmarshal(good, &m))
		sigs := m["signatures"].([]any)
		sigs[0].(map[string]any)["sig"] = base64.StdEncoding.EncodeToString(make([]byte, 64))
		bad, _ := json.Marshal(m)
		sum := sha256.Sum256(bad)
		assert.ErrorContains(t, admission.VerifyEvidenceDelivery(bad, "sha256:"+hex.EncodeToString(sum[:]), pin, f.keys, forgeNow), "trusted evidence key")
	})
	t.Run("evidence signed for another package", func(t *testing.T) {
		env, d := f.envelope(admission.EvidencePayloadType, "sha256:"+hex.EncodeToString(append(make([]byte, 31), 1)), forgeNow.Add(-time.Hour), forgeNow.Add(time.Hour))
		assert.ErrorContains(t, admission.VerifyEvidenceDelivery(env, d, pin, f.keys, forgeNow), "pinned package")
	})
	t.Run("expired evidence", func(t *testing.T) {
		env, d := f.envelope(admission.EvidencePayloadType, "sha256:"+pin, forgeNow.Add(-3*time.Hour), forgeNow.Add(-time.Hour))
		assert.ErrorContains(t, admission.VerifyEvidenceDelivery(env, d, pin, f.keys, forgeNow), "expired")
	})
	t.Run("evidence issued in the future", func(t *testing.T) {
		env, d := f.envelope(admission.EvidencePayloadType, "sha256:"+pin, forgeNow.Add(time.Hour), forgeNow.Add(2*time.Hour))
		assert.Error(t, admission.VerifyEvidenceDelivery(env, d, pin, f.keys, forgeNow))
	})
	t.Run("wrong payload type", func(t *testing.T) {
		env, d := f.envelope("application/vnd.in-toto+json", "sha256:"+pin, forgeNow.Add(-time.Hour), forgeNow.Add(time.Hour))
		assert.ErrorContains(t, admission.VerifyEvidenceDelivery(env, d, pin, f.keys, forgeNow), "payloadType")
	})
	t.Run("no trusted keys configured", func(t *testing.T) {
		assert.Error(t, admission.VerifyEvidenceDelivery(good, digest, pin, admission.TrustedKeys{}, forgeNow))
	})
	t.Run("not JSON", func(t *testing.T) {
		junk := []byte("nope")
		sum := sha256.Sum256(junk)
		assert.Error(t, admission.VerifyEvidenceDelivery(junk, "sha256:"+hex.EncodeToString(sum[:]), pin, f.keys, forgeNow))
	})
}

func TestEvidenceDirIsRefusedInProductionAndNeedsOptIn(t *testing.T) {
	t.Setenv(admission.EnvEvidenceDir, t.TempDir())
	t.Setenv(admission.EnvEnvironment, "")
	t.Setenv(admission.EvidenceDirOptIn, "1")
	for _, env := range []string{"production", "prod", "Production"} {
		_, err := admission.EvidenceDirFromEnv(env)
		assert.ErrorIs(t, err, admission.ProductionEvidenceDirError, env)
	}
	t.Setenv(admission.EnvEnvironment, "production") // omitting --environment must not dodge the refusal
	_, err := admission.EvidenceDirFromEnv("")
	assert.ErrorIs(t, err, admission.ProductionEvidenceDirError)
	t.Setenv(admission.EnvEnvironment, "")
	dir, err := admission.EvidenceDirFromEnv("staging")
	require.NoError(t, err)
	assert.NotEmpty(t, dir)
	t.Setenv(admission.EvidenceDirOptIn, "")
	_, err = admission.EvidenceDirFromEnv("staging")
	assert.ErrorContains(t, err, "opt-in")
	t.Setenv(admission.EnvEvidenceDir, "")
	dir, err = admission.EvidenceDirFromEnv("production")
	require.NoError(t, err)
	assert.Empty(t, dir)
}

func TestParseEvidenceKeysAcceptsHexAndBase64(t *testing.T) {
	f := newForgeEv(t)
	keys, err := admission.ParseEvidenceKeys([]byte("# c\n" + hex.EncodeToString(f.pub) + "\n" + base64.StdEncoding.EncodeToString(f.pub) + " # same key\n"))
	require.NoError(t, err)
	assert.Len(t, keys, 1)
	_, err = admission.ParseEvidenceKeys([]byte("zzzz"))
	assert.Error(t, err)
	_, err = admission.ParseEvidenceKeys([]byte("# nothing"))
	assert.Error(t, err)
}
