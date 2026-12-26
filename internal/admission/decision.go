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
	"io"
	"os"
	"strings"
	"time"
)

// Decision Contract v1 (skgate docs/DECISION_CONTRACT.md).
const (
	DecisionPayloadType   = "application/vnd.skgate.decision.v1+json"
	DecisionSchemaVersion = "skgate.decision/v1"
	// EvidencePayloadType is the skil SecurityEvidenceV1 DSSE payload type skgate requires.
	EvidencePayloadType = "application/vnd.skil.security-evidence.v1+json"
	// RequiredAudience is the audience skgate stamps into every signed decision.
	RequiredAudience = "skrun"
	// MaxDecisionLifetime is the longest remaining validity a verifier accepts.
	MaxDecisionLifetime = 7 * 24 * time.Hour
	maxClockSkew        = 5 * time.Minute
)

// Decision values skgate can return. Anything else is refused.
const (
	DecisionAllow            = "ALLOW"
	DecisionDeny             = "DENY"
	DecisionReviewRequired   = "REVIEW_REQUIRED"
	DecisionReassessRequired = "REASSESS_REQUIRED"
)

// Envelope is a DSSE envelope.
type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []Signature `json:"signatures"`
}

type Signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

// SignedPayload is the signed content of a decision (skgate internal/contract.Payload).
type SignedPayload struct {
	SchemaVersion string `json:"schema_version"`
	DecisionID    string `json:"decision_id"`
	Decision      string `json:"decision"`
	Environment   string `json:"environment"`
	// Tenant is signed by skgate versions that bind decisions to a tenant (omitted when untenanted).
	Tenant         string `json:"tenant,omitempty"`
	Audience       string `json:"audience"`
	ArtifactDigest string `json:"artifact_digest"`
	// PackageDigest is present exactly when ArtifactDigest is the digest of the unpacked tree (skil subject.tree_digest, S-18): it then
	// is the archive digest, the key skgate uses for admission, revocation and status.
	PackageDigest  string        `json:"package_digest,omitempty"`
	PolicyName     string        `json:"policy_name"`
	PolicyDigest   string        `json:"policy_digest"`
	EvidenceDigest string        `json:"evidence_digest,omitempty"`
	IssuedAt       string        `json:"issued_at"`
	ExpiresAt      string        `json:"expires_at"`
	IssuedBy       string        `json:"issued_by"`
	KeyID          string        `json:"key_id"`
	RuntimePolicy  runtimePolicy `json:"runtime_policy"`
	// ArtifactKind is absent for a skill and "hook" for a hook (skgate docs/DECISION_CONTRACT.md "Artifact kind"). Read it through Kind().
	ArtifactKind string `json:"artifact_kind,omitempty"`
}

// Artifact kinds of a decision.
const (
	KindSkill = "skill"
	KindHook  = "hook"
)

// checkArtifactKind accepts the two canonical encodings only: no member (skill) or "hook".
func checkArtifactKind(wire string) error {
	if wire != "" && wire != KindHook {
		return fmt.Errorf("unknown artifact_kind %q (absent means skill, %q means hook)", wire, KindHook)
	}
	return nil
}

// Kind is the artifact kind the decision admits.
func (p *SignedPayload) Kind() string {
	if p.ArtifactKind == KindHook {
		return KindHook
	}
	if p.ArtifactKind == "" {
		return KindSkill
	}
	return "invalid:" + p.ArtifactKind
}

type runtimePolicy struct {
	SchemaVersion       string   `json:"schema_version"`
	ArtifactDigest      string   `json:"artifact_digest"`
	AllowedCommands     []string `json:"allowed_commands"`
	AllowedSecrets      []string `json:"allowed_secrets"`
	AllowWorkspaceWrite bool     `json:"allow_workspace_write"`
	AllowNetwork        bool     `json:"allow_network"`
	TimeoutSeconds      int      `json:"timeout_seconds"`
	MaxOutputBytes      int64    `json:"max_output_bytes"`
}

// TrustedKeys is the set of skgate decision public keys, indexed by key id ("sha256:<hex of the raw public key>").
type TrustedKeys map[string]ed25519.PublicKey

// KeyID is the skgate/skil key id convention.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ParseTrustedKeys reads hex-encoded Ed25519 public keys, one per line ('#' starts a comment).
func ParseTrustedKeys(data []byte) (TrustedKeys, error) {
	keys := TrustedKeys{}
	for i, line := range strings.Split(string(data), "\n") {
		if j := strings.Index(line, "#"); j >= 0 {
			line = line[:j]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		raw, err := hex.DecodeString(line)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("trusted keys line %d: want a %d-byte Ed25519 public key in hex", i+1, ed25519.PublicKeySize)
		}
		keys[KeyID(ed25519.PublicKey(raw))] = ed25519.PublicKey(raw)
	}
	if len(keys) == 0 {
		return nil, errors.New("trusted key set is empty")
	}
	return keys, nil
}

// LoadTrustedKeys reads a trusted key file.
func LoadTrustedKeys(path string) (TrustedKeys, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("trusted keys: %w", err)
	}
	return ParseTrustedKeys(data)
}

func pae(payloadType string, payload []byte) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	b.Write(payload)
	return b.Bytes()
}

// verifyEnvelopeSig checks a DSSE envelope of the given payload type: canonical base64 and an Ed25519 signature by a trusted key over the PAE
// of the raw payload. It returns the raw payload.
func verifyEnvelopeSig(env Envelope, keys TrustedKeys, payloadType string) ([]byte, error) {
	if len(keys) == 0 {
		return nil, errors.New("no trusted skgate keys configured")
	}
	if env.PayloadType != payloadType {
		return nil, fmt.Errorf("payloadType %q is not %q", env.PayloadType, payloadType)
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil {
		return nil, errors.New("payload is not canonical base64")
	}
	for _, s := range env.Signatures {
		pub, ok := keys[s.KeyID]
		if !ok {
			continue
		}
		sig, err := base64.StdEncoding.Strict().DecodeString(s.Sig)
		if err != nil || len(sig) != ed25519.SignatureSize {
			continue
		}
		if ed25519.Verify(pub, pae(env.PayloadType, raw), sig) {
			return raw, nil
		}
	}
	return nil, errors.New("signature does not verify against any trusted skgate key")
}

// VerifyDecision checks a Decision Contract v1 envelope: signature by a trusted key over the PAE of the raw payload bytes, strict payload,
// ALLOW, audience, and the validity window. It does not compare artifact or environment; see Expect.
func VerifyDecision(env Envelope, keys TrustedKeys, now time.Time) (*SignedPayload, error) {
	if len(keys) == 0 {
		return nil, errors.New("no trusted skgate decision keys configured")
	}
	if env.PayloadType != DecisionPayloadType {
		return nil, fmt.Errorf("decision payloadType %q is not %q", env.PayloadType, DecisionPayloadType)
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil {
		return nil, errors.New("decision payload is not canonical base64")
	}
	verified := false
	for _, s := range env.Signatures {
		pub, ok := keys[s.KeyID]
		if !ok {
			continue
		}
		sig, err := base64.StdEncoding.Strict().DecodeString(s.Sig)
		if err != nil || len(sig) != ed25519.SignatureSize {
			continue
		}
		if ed25519.Verify(pub, pae(env.PayloadType, raw), sig) {
			verified = true
			break
		}
	}
	if !verified {
		return nil, errors.New("decision signature does not verify against any trusted skgate key")
	}
	if err := rejectDuplicateKeys(raw); err != nil {
		return nil, fmt.Errorf("decision payload: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var p SignedPayload
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("decision payload: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("decision payload: trailing data")
	}
	if p.SchemaVersion != DecisionSchemaVersion {
		return nil, fmt.Errorf("decision schema_version %q is not %q", p.SchemaVersion, DecisionSchemaVersion)
	}
	if p.Decision != DecisionAllow {
		return nil, fmt.Errorf("signed decision is %q, not ALLOW", p.Decision)
	}
	if p.Audience != RequiredAudience {
		return nil, fmt.Errorf("decision audience %q is not %q", p.Audience, RequiredAudience)
	}
	if p.DecisionID == "" {
		return nil, errors.New("decision has no decision_id")
	}
	issued, err := time.Parse(time.RFC3339, p.IssuedAt)
	if err != nil {
		return nil, errors.New("decision issued_at is not RFC 3339")
	}
	exp, err := time.Parse(time.RFC3339, p.ExpiresAt)
	if err != nil {
		return nil, errors.New("decision expires_at is not RFC 3339")
	}
	if issued.After(now.Add(maxClockSkew)) {
		return nil, errors.New("decision issued_at is in the future")
	}
	if !now.Before(exp) {
		return nil, fmt.Errorf("decision expired at %s", p.ExpiresAt)
	}
	if exp.Sub(now) > MaxDecisionLifetime {
		return nil, errors.New("decision remaining lifetime exceeds 7 days")
	}
	if p.RuntimePolicy.ArtifactDigest != p.ArtifactDigest {
		return nil, errors.New("decision runtime_policy.artifact_digest differs from artifact_digest")
	}
	if err := checkArtifactKind(p.ArtifactKind); err != nil {
		return nil, fmt.Errorf("decision: %w", err)
	}
	return &p, nil
}

// Expect binds a verified payload to the exact artifact digest ("sha256:<hex>") and environment the caller is acting on.
func (p *SignedPayload) Expect(digest, environment string) error {
	if p.AdmissionDigest() != digest {
		return fmt.Errorf("decision is bound to artifact %s, not %s", p.AdmissionDigest(), digest)
	}
	if p.Environment != environment {
		return fmt.Errorf("decision is for environment %q, not %q", p.Environment, environment)
	}
	return nil
}

// AdmissionDigest is the archive digest the decision was made for: package_digest when artifact_digest is a tree digest, else artifact_digest.
func (p *SignedPayload) AdmissionDigest() string {
	if p.PackageDigest != "" {
		return p.PackageDigest
	}
	return p.ArtifactDigest
}

// BoundTreeDigest is the tree digest the decision binds (artifact_digest when package_digest names the archive), or "" when the decision is
// bound to the archive only.
func (p *SignedPayload) BoundTreeDigest() string {
	if p.PackageDigest != "" {
		return p.ArtifactDigest
	}
	return ""
}

// Decision Contract v1.1 (skgate docs/DECISION_CONTRACT.md "v1.1"): the v1 payload plus the signing gate's mode.
const (
	DecisionPayloadTypeV11   = "application/vnd.skgate.decision.v1.1+json"
	DecisionSchemaVersionV11 = "skgate.decision/v1.1"
)

// SignedPayloadV11 is the signed content of a v1.1 decision.
type SignedPayloadV11 struct {
	SignedPayload
	Production bool   `json:"production"`
	GateID     string `json:"gate_id"`
	KeyCustody string `json:"key_custody"`
}

// VerifyDecisionV11 verifies a v1.1 envelope exactly like a v1 one (trusted key, PAE over the raw bytes, strict payload without unknown or
// duplicate members, ALLOW, audience, validity window) and requires it to describe the same decision as the verified v1 payload.
func VerifyDecisionV11(env Envelope, keys TrustedKeys, now time.Time, v1 *SignedPayload) (*SignedPayloadV11, error) {
	raw, err := verifyEnvelopeSig(env, keys, DecisionPayloadTypeV11)
	if err != nil {
		return nil, err
	}
	if err := rejectDuplicateKeys(raw); err != nil {
		return nil, fmt.Errorf("payload: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var p SignedPayloadV11
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("payload: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("payload: trailing data")
	}
	if p.SchemaVersion != DecisionSchemaVersionV11 || p.Decision != DecisionAllow || p.Audience != RequiredAudience {
		return nil, errors.New("payload is not a v1.1 ALLOW decision for skrun")
	}
	if p.GateID == "" {
		return nil, errors.New("decision names no gate")
	}
	if err := checkArtifactKind(p.ArtifactKind); err != nil {
		return nil, err
	}
	exp, err := time.Parse(time.RFC3339, p.ExpiresAt)
	if err != nil || !now.Before(exp) {
		return nil, errors.New("decision expired or has no valid expires_at")
	}
	if v1 != nil {
		if p.DecisionID != v1.DecisionID || p.Environment != v1.Environment || p.Tenant != v1.Tenant || p.ArtifactDigest != v1.ArtifactDigest ||
			p.PackageDigest != v1.PackageDigest || p.PolicyDigest != v1.PolicyDigest || p.EvidenceDigest != v1.EvidenceDigest || p.ExpiresAt != v1.ExpiresAt || p.ArtifactKind != v1.ArtifactKind {
			return nil, errors.New("v1.1 decision differs from the v1 decision")
		}
	}
	return &p, nil
}

// Expiry returns the decision's expiry time.
func (p *SignedPayload) Expiry() time.Time {
	t, _ := time.Parse(time.RFC3339, p.ExpiresAt)
	return t
}

// rejectDuplicateKeys refuses a JSON document with a repeated object member at any depth.
func rejectDuplicateKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var walk func() error
	walk = func() error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		d, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		switch d {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return err
				}
				k, _ := kt.(string)
				if seen[k] {
					return fmt.Errorf("duplicate member %q", k)
				}
				seen[k] = true
				if err := walk(); err != nil {
					return err
				}
			}
		case '[':
			for dec.More() {
				if err := walk(); err != nil {
					return err
				}
			}
		}
		_, err = dec.Token()
		return err
	}
	return walk()
}
