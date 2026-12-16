package admission

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The trust registry is skgate's root-signed, versioned, rollback-protected bundle of trusted keys (skgate docs/TRUST_REGISTRY.md). In production
// skpm takes the evidence signer keys ONLY from it: a key list in a plain file (SKPM_EVIDENCE_TRUSTED_KEYS_FILE) is refused, so removing a key from
// the registry (revocation of a signer) takes effect at the next install, and an old, still validly signed registry cannot bring the key back.
const (
	EnvTrustBundle   = "SKPM_TRUST_BUNDLE"
	EnvTrustRootKeys = "SKPM_TRUST_ROOT_KEYS_FILE"
	EnvTrustState    = "SKPM_TRUST_STATE"
	EnvTrustGenesis  = "SKPM_TRUST_GENESIS"

	TrustRegistryPayloadType = "application/vnd.skgate.trust-registry.v1+json"
	trustRegistrySchema      = "skgate.trust-registry/v1"
	purposeEvidenceProvider  = "evidence-provider"
)

type registryKey struct {
	ID           string `json:"id"`
	Algorithm    string `json:"algorithm"`
	PublicKeyPEM string `json:"public_key_pem"`
	NotBefore    string `json:"not_before,omitempty"`
	NotAfter     string `json:"not_after,omitempty"`
	Purpose      string `json:"purpose"`
	Scope        any    `json:"scope,omitempty"`
}

type registryBundle struct {
	SchemaVersion  string        `json:"schema_version"`
	Version        int64         `json:"version"`
	PreviousDigest string        `json:"previous_digest"`
	IssuedAt       string        `json:"issued_at"`
	ExpiresAt      string        `json:"expires_at"`
	TrustedKeys    []registryKey `json:"trusted_keys"`
	ApproverKeys   []registryKey `json:"approver_keys,omitempty"`
}

type registryState struct {
	Version   int64  `json:"version"`
	Digest    string `json:"digest"`
	UpdatedAt string `json:"updated_at"`
}

// TrustRegistryConfig names the inputs of a registry load.
type TrustRegistryConfig struct {
	BundlePath, RootKeysPath, StatePath string
	Genesis                             bool
}

// TrustRegistryFromEnv reads the configuration; ok is false when no registry is configured at all.
func TrustRegistryFromEnv() (cfg TrustRegistryConfig, ok bool) {
	cfg = TrustRegistryConfig{BundlePath: strings.TrimSpace(os.Getenv(EnvTrustBundle)), RootKeysPath: strings.TrimSpace(os.Getenv(EnvTrustRootKeys)),
		StatePath: strings.TrimSpace(os.Getenv(EnvTrustState)), Genesis: os.Getenv(EnvTrustGenesis) == "1"}
	return cfg, cfg.BundlePath != "" || cfg.RootKeysPath != "" || cfg.StatePath != ""
}

// LoadTrustRegistry verifies the bundle (pinned root signature, expiry, strict schema, version monotonicity, previous-digest chain, explicit
// genesis) and records it atomically in the state file. It returns the keys evidence may be accepted from. Nothing is accepted on first use.
func LoadTrustRegistry(c TrustRegistryConfig, now time.Time) (TrustedKeys, error) {
	if c.BundlePath == "" || c.RootKeysPath == "" || c.StatePath == "" {
		return nil, fmt.Errorf("the trust registry needs %s, %s and %s", EnvTrustBundle, EnvTrustRootKeys, EnvTrustState)
	}
	rootData, err := os.ReadFile(c.RootKeysPath)
	if err != nil {
		return nil, fmt.Errorf("trust root keys: %w", err)
	}
	roots, err := parseRootKeys(rootData)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(c.BundlePath)
	if err != nil {
		return nil, fmt.Errorf("trust bundle: %w", err)
	}
	var env Envelope
	if err := decodeStrict(raw, &env); err != nil {
		return nil, fmt.Errorf("trust bundle is not a DSSE envelope: %w", err)
	}
	if env.PayloadType != TrustRegistryPayloadType {
		return nil, fmt.Errorf("trust bundle payloadType %q is not %q", env.PayloadType, TrustRegistryPayloadType)
	}
	payload, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil || len(payload) == 0 {
		return nil, errors.New("trust bundle payload is not canonical base64")
	}
	signed := false
	for _, s := range env.Signatures {
		sig, err := base64.StdEncoding.Strict().DecodeString(s.Sig)
		if err != nil || len(sig) != ed25519.SignatureSize {
			continue
		}
		for _, r := range roots {
			if ed25519.Verify(r, pae(env.PayloadType, payload), sig) {
				signed = true
			}
		}
	}
	if !signed {
		return nil, errors.New("the trust bundle is not signed by a pinned root key")
	}
	if err := rejectDuplicateKeys(payload); err != nil {
		return nil, fmt.Errorf("trust bundle: %w", err)
	}
	var b registryBundle
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return nil, fmt.Errorf("trust bundle: %w", err)
	}
	if b.SchemaVersion != trustRegistrySchema || b.Version < 1 {
		return nil, errors.New("unsupported trust bundle schema or version")
	}
	iss, e1 := time.Parse(time.RFC3339, b.IssuedAt)
	exp, e2 := time.Parse(time.RFC3339, b.ExpiresAt)
	if e1 != nil || e2 != nil || !exp.After(iss) || iss.After(now.Add(maxClockSkew)) {
		return nil, errors.New("trust bundle validity window is malformed or in the future")
	}
	if !now.Before(exp) {
		return nil, fmt.Errorf("the trust registry expired at %s: obtain a newer signed bundle", exp.UTC().Format(time.RFC3339))
	}
	sum := sha256.Sum256(payload)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	if err := acceptRegistry(c.StatePath, b, digest, c.Genesis, now); err != nil {
		return nil, err
	}
	keys := TrustedKeys{}
	for _, k := range b.TrustedKeys {
		if k.Purpose != purposeEvidenceProvider || k.Algorithm != "ed25519" {
			continue
		}
		if k.NotBefore != "" {
			if t, err := time.Parse(time.RFC3339, k.NotBefore); err != nil || now.Before(t) {
				continue
			}
		}
		if k.NotAfter != "" {
			if t, err := time.Parse(time.RFC3339, k.NotAfter); err != nil || !now.Before(t) {
				continue
			}
		}
		blk, _ := pem.Decode([]byte(k.PublicKeyPEM))
		if blk == nil {
			return nil, fmt.Errorf("trust bundle key %q: not PEM", k.ID)
		}
		pk, err := x509.ParsePKIXPublicKey(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("trust bundle key %q: %w", k.ID, err)
		}
		edk, ok := pk.(ed25519.PublicKey)
		if !ok {
			return nil, fmt.Errorf("trust bundle key %q is not Ed25519", k.ID)
		}
		keys[KeyID(edk)] = edk
	}
	if len(keys) == 0 {
		return nil, errors.New("the trust registry holds no usable evidence-provider key")
	}
	return keys, nil
}

func parseRootKeys(b []byte) ([]ed25519.PublicKey, error) {
	var out []ed25519.PublicKey
	for _, ln := range strings.Split(string(b), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		raw, err := hex.DecodeString(ln)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, errors.New("trust root key file: every line must be a hex-encoded 32-byte Ed25519 public key")
		}
		out = append(out, ed25519.PublicKey(raw))
	}
	if len(out) == 0 {
		return nil, errors.New("trust root key file holds no key")
	}
	return out, nil
}

func acceptRegistry(statePath string, b registryBundle, digest string, genesis bool, now time.Time) error {
	var cur *registryState
	if data, err := os.ReadFile(statePath); err == nil {
		var s registryState
		d := json.NewDecoder(bytes.NewReader(data))
		d.DisallowUnknownFields()
		if err := d.Decode(&s); err != nil || s.Version < 1 || s.Digest == "" {
			return errors.New("trust state is corrupt: refusing (restore it from a backup or re-bootstrap deliberately)")
		}
		cur = &s
	} else if !os.IsNotExist(err) {
		return err
	}
	switch {
	case cur == nil && !genesis:
		return fmt.Errorf("there is no trust state and %s=1 was not given: the first trust registry must be installed deliberately, never implicitly", EnvTrustGenesis)
	case cur == nil:
		if b.Version != 1 || b.PreviousDigest != "" {
			return errors.New("a genesis bundle must have version 1 and no previous digest")
		}
	case b.Version == cur.Version && digest == cur.Digest:
		return nil // the same bundle again
	case genesis:
		return fmt.Errorf("%s=1 is only valid when there is no trust state", EnvTrustGenesis)
	case b.Version <= cur.Version:
		return fmt.Errorf("rollback refused: trust bundle version %d is not newer than the installed version %d", b.Version, cur.Version)
	case b.PreviousDigest != cur.Digest:
		return errors.New("the trust bundle does not chain to the installed registry (previous_digest differs): refusing a fork or a skipped update")
	}
	out, _ := json.Marshal(registryState{Version: b.Version, Digest: digest, UpdatedAt: now.UTC().Format(time.RFC3339)})
	dir := filepath.Dir(statePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".trust-state-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(out); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), statePath); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// EvidenceKeysFor returns the keys evidence is accepted from in the given environment. Production requires the verified trust registry and refuses
// a plain key file; other environments may use either (the file is the documented non-production path).
func EvidenceKeysFor(environment string, now time.Time) (TrustedKeys, error) {
	cfg, configured := TrustRegistryFromEnv()
	if IsProduction(environment) {
		if os.Getenv(EnvEvidenceKeys) != "" {
			return nil, fmt.Errorf("%s is refused in production: evidence signer keys come from the root-signed trust registry (%s, %s, %s)", EnvEvidenceKeys, EnvTrustBundle, EnvTrustRootKeys, EnvTrustState)
		}
		if !configured {
			return nil, fmt.Errorf("production requires the trust registry (%s, %s, %s): evidence signer keys are never taken from a plain file", EnvTrustBundle, EnvTrustRootKeys, EnvTrustState)
		}
		return LoadTrustRegistry(cfg, now)
	}
	if configured {
		return LoadTrustRegistry(cfg, now)
	}
	return LoadEvidenceKeys()
}
