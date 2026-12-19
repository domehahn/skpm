package admission

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Payload types of the supporting attestations skgate consumes next to the security evidence (skillspec docs/payload-types.md).
const (
	// ProvenancePayloadType is the in-toto provenance statement `skil provenance create` signs with the builder key. skgate verifies it as the
	// policy's signature and provenance requirement (evidence.dsse_envelope).
	ProvenancePayloadType = "application/vnd.in-toto+json"
	// VerifiedEvaluationPayloadType is skeval's Verified Evaluation. skgate requires it when the policy sets assurance.require_evaluation, which a
	// production gate always does (evidence.verified_evaluation).
	VerifiedEvaluationPayloadType = "application/vnd.skeval.verified-evaluation.v1+json"
)

// Supporting are the signed attestations forwarded to skgate next to the security evidence, unchanged. skpm establishes no trust in them: skgate
// verifies them against its own trust roots and binds them to the subject. A policy that requires them DENYs when they are absent, so leaving one
// out can never admit more; forwarding them is what makes a policy with signatures.required / provenance.required / require_evaluation reachable.
type Supporting struct {
	Provenance         json.RawMessage
	VerifiedEvaluation json.RawMessage
}

// BundleProvider is the optional capability of an evidence source that also delivers the supporting attestations of the same package. The
// provenance and evaluation come from the SAME source as the evidence (never mixed across sources).
type BundleProvider interface {
	Bundle(ctx context.Context, s Subject) (json.RawMessage, Supporting, error)
}

// bundleOf asks p for the evidence and, when p can, for the supporting attestations.
func bundleOf(ctx context.Context, p EvidenceProvider, s Subject) (json.RawMessage, Supporting, error) {
	if bp, ok := p.(BundleProvider); ok {
		return bp.Bundle(ctx, s)
	}
	ev, err := p.Evidence(ctx, s)
	return ev, Supporting{}, err
}

// Bundle implements BundleProvider for a chain: the first provider that has evidence delivers evidence and supporting attestations.
func (c Chain) Bundle(ctx context.Context, s Subject) (json.RawMessage, Supporting, error) {
	for _, p := range c {
		ev, sup, err := bundleOf(ctx, p, s)
		if err == nil {
			return ev, sup, nil
		}
		if !errors.Is(err, ErrNoEvidence) {
			return nil, Supporting{}, err
		}
	}
	return nil, Supporting{}, ErrNoEvidence
}

// Bundle implements BundleProvider for the evidence directory: <digest>.json (required), <digest>.provenance.json and
// <digest>.verified-evaluation.json (optional; a present but malformed file is an error, never ignored).
func (d DirEvidence) Bundle(ctx context.Context, s Subject) (json.RawMessage, Supporting, error) {
	ev, err := d.Evidence(ctx, s)
	if err != nil {
		return nil, Supporting{}, err
	}
	var sup Supporting
	for _, f := range []struct {
		suffix, payloadType string
		dst                 *json.RawMessage
	}{{".provenance.json", ProvenancePayloadType, &sup.Provenance}, {".verified-evaluation.json", VerifiedEvaluationPayloadType, &sup.VerifiedEvaluation}} {
		data, err := readOptional(filepath.Join(d.Dir, s.Digest+f.suffix))
		if err != nil {
			return nil, Supporting{}, err
		}
		if data == nil {
			continue
		}
		if err := ValidateSupportingEnvelope(data, f.payloadType); err != nil {
			return nil, Supporting{}, fmt.Errorf("%s%s: %w", s.Digest, f.suffix, err)
		}
		*f.dst = json.RawMessage(data)
	}
	return ev, sup, nil
}

func readOptional(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBody+1))
	if err != nil || len(data) > maxBody {
		return nil, fmt.Errorf("%s unreadable or too large", filepath.Base(path))
	}
	return data, nil
}

// ValidateSupportingEnvelope checks the shape of a supporting attestation: a strict DSSE envelope of exactly payloadType, canonical base64
// payload, at least one signature. Its signature and subject binding are verified by skgate.
func ValidateSupportingEnvelope(data []byte, payloadType string) error {
	var env Envelope
	if err := decodeStrict(data, &env); err != nil {
		return fmt.Errorf("not a DSSE envelope: %w", err)
	}
	if env.PayloadType != payloadType {
		return fmt.Errorf("payloadType %q is not %q", env.PayloadType, payloadType)
	}
	if raw, err := base64.StdEncoding.Strict().DecodeString(env.Payload); err != nil || len(raw) == 0 {
		return errors.New("payload is not canonical base64")
	}
	if len(env.Signatures) == 0 {
		return errors.New("envelope is unsigned")
	}
	return nil
}

// VerifyDigest checks that raw hashes to want ("sha256:<hex>"): content-addressed delivery, replaced bytes are refused.
func VerifyDigest(raw []byte, want string) error {
	sum := sha256.Sum256(raw)
	if got := "sha256:" + hex.EncodeToString(sum[:]); got != want {
		return fmt.Errorf("bytes hash to %s, the registry announced %s (replaced or tampered)", got, want)
	}
	return nil
}
