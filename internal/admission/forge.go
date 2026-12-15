package admission

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// EnvEvidenceKeys names the file with the Ed25519 public keys evidence is accepted from (the keys the SkillForge namespace and skgate trust
// for the evidence-provider purpose). One key per line, hex (64 chars) or base64 (raw 32 bytes), '#' starts a comment.
const EnvEvidenceKeys = "SKPM_EVIDENCE_TRUSTED_KEYS_FILE"

// ParseEvidenceKeys reads trusted evidence signer keys. The key id is the sha256 fingerprint skil uses ("sha256:<hex of the raw key>").
func ParseEvidenceKeys(data []byte) (TrustedKeys, error) {
	keys := TrustedKeys{}
	for i, line := range strings.Split(string(data), "\n") {
		if j := strings.Index(line, "#"); j >= 0 {
			line = line[:j]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var raw []byte
		if b, err := hex.DecodeString(line); err == nil && len(b) == ed25519.PublicKeySize {
			raw = b
		} else if b, err := base64.StdEncoding.DecodeString(line); err == nil && len(b) == ed25519.PublicKeySize {
			raw = b
		} else {
			return nil, fmt.Errorf("evidence keys line %d: want a raw %d-byte Ed25519 public key in hex or base64", i+1, ed25519.PublicKeySize)
		}
		keys[KeyID(ed25519.PublicKey(raw))] = ed25519.PublicKey(raw)
	}
	if len(keys) == 0 {
		return nil, errors.New("trusted evidence key set is empty")
	}
	return keys, nil
}

// LoadEvidenceKeys reads the trusted evidence keys named by SKPM_EVIDENCE_TRUSTED_KEYS_FILE. Missing configuration is an error: delivery from a
// registry is only accepted when skpm can verify the evidence signature itself.
func LoadEvidenceKeys() (TrustedKeys, error) {
	path := strings.TrimSpace(os.Getenv(EnvEvidenceKeys))
	if path == "" {
		return nil, fmt.Errorf("no trusted evidence keys configured (%s)", EnvEvidenceKeys)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("trusted evidence keys: %w", err)
	}
	return ParseEvidenceKeys(data)
}

// evidenceSubject is the part of skil SecurityEvidenceV1 skpm itself needs.
type evidenceSubject struct {
	Subject struct {
		Digest string `json:"digest"`
	} `json:"subject"`
	IssuedAt  string `json:"issued_at"`
	ExpiresAt string `json:"expires_at"`
}

// VerifyEvidenceDelivery checks evidence that a registry delivered, before it is forwarded to skgate:
//
//  1. the bytes hash to exactly the digest the registry promised (content addressing; catches substitution and tampering in transit/at rest),
//  2. the envelope is a DSSE envelope of the skil security evidence payload type with a signature that verifies, over the PAE of the raw
//     payload, against a key from the locally trusted evidence keys (the registry is not a root of trust),
//  3. the signed subject digest is the lockfile pin ("sha256:<subjectHex>"),
//  4. the signed validity window contains now (expiry is mandatory).
//
// skgate repeats the authoritative checks with its own policy; this is the consumer-side half of the chain.
func VerifyEvidenceDelivery(raw []byte, wantDigest, subjectHex string, keys TrustedKeys, now time.Time) error {
	if len(keys) == 0 {
		return fmt.Errorf("no trusted evidence keys configured (%s)", EnvEvidenceKeys)
	}
	sum := sha256.Sum256(raw)
	if got := "sha256:" + hex.EncodeToString(sum[:]); got != wantDigest {
		return fmt.Errorf("evidence bytes hash to %s, the registry announced %s (replaced or tampered evidence)", got, wantDigest)
	}
	var env Envelope
	if err := decodeStrict(raw, &env); err != nil {
		return fmt.Errorf("evidence is not a DSSE envelope: %w", err)
	}
	if env.PayloadType != EvidencePayloadType {
		return fmt.Errorf("evidence payloadType %q is not %q", env.PayloadType, EvidencePayloadType)
	}
	payload, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil || len(payload) == 0 {
		return errors.New("evidence payload is not canonical base64")
	}
	signed := false
	for _, s := range env.Signatures {
		pub, ok := keys[s.KeyID]
		if !ok {
			continue
		}
		sig, err := base64.StdEncoding.Strict().DecodeString(s.Sig)
		if err != nil || len(sig) != ed25519.SignatureSize {
			continue
		}
		if ed25519.Verify(pub, pae(env.PayloadType, payload), sig) {
			signed = true
			break
		}
	}
	if !signed {
		return errors.New("evidence signature does not verify against any trusted evidence key")
	}
	if err := rejectDuplicateKeys(payload); err != nil {
		return fmt.Errorf("evidence payload: %w", err)
	}
	var ev evidenceSubject
	if err := json.NewDecoder(bytes.NewReader(payload)).Decode(&ev); err != nil {
		return fmt.Errorf("evidence payload: %w", err)
	}
	if ev.Subject.Digest != "sha256:"+subjectHex {
		return fmt.Errorf("evidence is signed for %q, not for the pinned package sha256:%s", ev.Subject.Digest, subjectHex)
	}
	exp, err := time.Parse(time.RFC3339, ev.ExpiresAt)
	if err != nil {
		return errors.New("evidence has no valid expires_at; unbounded evidence is refused")
	}
	if !now.Before(exp) {
		return fmt.Errorf("evidence expired at %s", ev.ExpiresAt)
	}
	if iss, err := time.Parse(time.RFC3339, ev.IssuedAt); err != nil || iss.After(now.Add(maxClockSkew)) {
		return errors.New("evidence issued_at is missing or in the future")
	}
	return nil
}

// ProductionEvidenceDirError is returned when the evidence directory is configured for a production environment.
var ProductionEvidenceDirError = errors.New("SKPM_EVIDENCE_DIR (manually provided evidence files) is refused in production: evidence is fetched from the registry by digest and verified")

// EvidenceDirOptIn must be set (to "1") together with SKPM_EVIDENCE_DIR: the directory is a test/offline option, never an implicit fallback.
const EvidenceDirOptIn = "SKPM_ALLOW_EVIDENCE_DIR"

// EvidenceDirFromEnv returns the directory evidence provider for the explicit test/offline option, or "" when it is not in use. It refuses
// SKPM_EVIDENCE_DIR in a production environment, and refuses it unless it was explicitly opted into.
func EvidenceDirFromEnv(environment string) (string, error) {
	dir := strings.TrimSpace(os.Getenv(EnvEvidenceDir))
	if dir == "" {
		return "", nil
	}
	if IsProduction(environment) || ProductionContext(environment) {
		return "", ProductionEvidenceDirError
	}
	if os.Getenv(EvidenceDirOptIn) != "1" {
		return "", fmt.Errorf("%s is a test/offline option and needs %s=1 as explicit opt-in", EnvEvidenceDir, EvidenceDirOptIn)
	}
	return dir, nil
}

