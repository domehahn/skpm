package admission_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/domehahn/skpm/v2/internal/admission"
	"github.com/stretchr/testify/require"
)

type registryEnv struct {
	t        *testing.T
	dir      string
	rootPub  ed25519.PublicKey
	rootPriv ed25519.PrivateKey
	bundle   string
	state    string
	roots    string
}

func newRegistryEnv(t *testing.T) *registryEnv {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	e := &registryEnv{t: t, dir: t.TempDir(), rootPub: pub, rootPriv: priv}
	e.bundle, e.state, e.roots = filepath.Join(e.dir, "bundle.json"), filepath.Join(e.dir, "state.json"), filepath.Join(e.dir, "roots")
	require.NoError(t, os.WriteFile(e.roots, []byte(hex.EncodeToString(pub)+"\n"), 0o600))
	return e
}

func pemOf(t *testing.T, pub ed25519.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// write signs and stores a bundle trusting the given evidence keys.
func (e *registryEnv) write(version int64, prev string, now time.Time, keys ...ed25519.PublicKey) string {
	var tk []map[string]any
	for i, k := range keys {
		tk = append(tk, map[string]any{"id": "k" + string(rune('0'+i)), "purpose": "evidence-provider", "algorithm": "ed25519", "public_key_pem": pemOf(e.t, k)})
	}
	payload, err := json.Marshal(map[string]any{"schema_version": "skgate.trust-registry/v1", "version": version, "previous_digest": prev,
		"issued_at": now.Add(-time.Hour).Format(time.RFC3339), "expires_at": now.Add(24 * time.Hour).Format(time.RFC3339), "trusted_keys": tk})
	require.NoError(e.t, err)
	pt := admission.TrustRegistryPayloadType
	sig := ed25519.Sign(e.rootPriv, []byte("DSSEv1 "+itoa(len(pt))+" "+pt+" "+itoa(len(payload))+" "+string(payload)))
	env, _ := json.Marshal(map[string]any{"payloadType": pt, "payload": base64.StdEncoding.EncodeToString(payload),
		"signatures": []map[string]string{{"keyid": "root", "sig": base64.StdEncoding.EncodeToString(sig)}}})
	require.NoError(e.t, os.WriteFile(e.bundle, env, 0o600))
	sum := sha256.Sum256(payload)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func (e *registryEnv) cfg(genesis bool) admission.TrustRegistryConfig {
	return admission.TrustRegistryConfig{BundlePath: e.bundle, RootKeysPath: e.roots, StatePath: e.state, Genesis: genesis}
}

func TestTrustRegistryBootstrapRollbackAndKeyRemoval(t *testing.T) {
	now := time.Now()
	e := newRegistryEnv(t)
	k1, _, _ := ed25519.GenerateKey(rand.Reader)
	k2, _, _ := ed25519.GenerateKey(rand.Reader)

	d1 := e.write(1, "", now, k1, k2)
	_, err := admission.LoadTrustRegistry(e.cfg(false), now)
	require.ErrorContains(t, err, "installed deliberately", "no trust on first use")
	keys, err := admission.LoadTrustRegistry(e.cfg(true), now)
	require.NoError(t, err)
	require.Contains(t, keys, admission.KeyID(k1))
	require.Contains(t, keys, admission.KeyID(k2))
	old, _ := os.ReadFile(e.bundle)

	// key k1 is revoked by the next registry version: it is gone from the accepted set
	_ = e.write(2, d1, now, k2)
	keys, err = admission.LoadTrustRegistry(e.cfg(false), now)
	require.NoError(t, err)
	require.NotContains(t, keys, admission.KeyID(k1), "a key removed from the registry is no longer accepted")

	// the old, still validly signed registry that trusts k1 again is refused (rollback)
	require.NoError(t, os.WriteFile(e.bundle, old, 0o600))
	_, err = admission.LoadTrustRegistry(e.cfg(false), now)
	require.ErrorContains(t, err, "rollback refused")
	// genesis cannot be used to reset an installed state
	_, err = admission.LoadTrustRegistry(e.cfg(true), now)
	require.Error(t, err)

	// a bundle that does not chain, one signed by a different root and an expired one are refused
	_ = e.write(3, "sha256:"+hex.EncodeToString(make([]byte, 32)), now, k2)
	_, err = admission.LoadTrustRegistry(e.cfg(false), now)
	require.ErrorContains(t, err, "does not chain")
	other := newRegistryEnv(t)
	other.bundle, other.state = e.bundle, filepath.Join(other.dir, "s")
	_ = other.write(1, "", now, k1)
	_, err = admission.LoadTrustRegistry(admission.TrustRegistryConfig{BundlePath: e.bundle, RootKeysPath: e.roots, StatePath: filepath.Join(e.dir, "fresh"), Genesis: true}, now)
	require.ErrorContains(t, err, "not signed by a pinned root key")
	_ = e.write(1, "", now, k1)
	_, err = admission.LoadTrustRegistry(admission.TrustRegistryConfig{BundlePath: e.bundle, RootKeysPath: e.roots, StatePath: filepath.Join(e.dir, "fresh2"), Genesis: true}, now.Add(48*time.Hour))
	require.ErrorContains(t, err, "expired")
}

func TestProductionTakesEvidenceKeysOnlyFromTheRegistry(t *testing.T) {
	now := time.Now()
	e := newRegistryEnv(t)
	k1, _, _ := ed25519.GenerateKey(rand.Reader)
	_ = e.write(1, "", now, k1)
	plain := filepath.Join(e.dir, "keys")
	require.NoError(t, os.WriteFile(plain, []byte(hex.EncodeToString(k1)+"\n"), 0o600))

	t.Setenv(admission.EnvEvidenceKeys, plain)
	_, err := admission.EvidenceKeysFor("production", now)
	require.ErrorContains(t, err, "refused in production")
	t.Setenv(admission.EnvEvidenceKeys, "")
	_, err = admission.EvidenceKeysFor("production", now)
	require.ErrorContains(t, err, "requires the trust registry")

	t.Setenv(admission.EnvTrustBundle, e.bundle)
	t.Setenv(admission.EnvTrustRootKeys, e.roots)
	t.Setenv(admission.EnvTrustState, e.state)
	_, err = admission.EvidenceKeysFor("production", now)
	require.ErrorContains(t, err, "installed deliberately")
	t.Setenv(admission.EnvTrustGenesis, "1")
	keys, err := admission.EvidenceKeysFor("production", now)
	require.NoError(t, err)
	require.Contains(t, keys, admission.KeyID(k1))

	// non-production keeps the plain file
	t.Setenv(admission.EnvTrustBundle, "")
	t.Setenv(admission.EnvTrustRootKeys, "")
	t.Setenv(admission.EnvTrustState, "")
	t.Setenv(admission.EnvEvidenceKeys, plain)
	keys, err = admission.EvidenceKeysFor("development", now)
	require.NoError(t, err)
	require.Contains(t, keys, admission.KeyID(k1))
}
