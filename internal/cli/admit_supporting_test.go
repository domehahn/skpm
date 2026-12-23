package cli

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/domehahn/skpm/v2/internal/admission"
	"github.com/domehahn/skpm/v2/internal/registry"
)

// fakeEvidenceStore serves envelopes by digest exactly as a registry holds them.
type fakeEvidenceStore struct{ byDigest map[string][]byte }

func (f fakeEvidenceStore) ResolveVerified(context.Context, registry.SkillRef, string) (*registry.VerifiedResolution, error) {
	return nil, registry.ErrUnsupported
}

func (f fakeEvidenceStore) FetchEvidence(_ context.Context, _ registry.SkillVersionRef, digest string) ([]byte, error) {
	b, ok := f.byDigest[digest]
	if !ok {
		return nil, registry.ErrUnsupported
	}
	return b, nil
}

func envelopeOf(t *testing.T, payloadType string) ([]byte, string) {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"payloadType": payloadType,
		"payload":     base64.StdEncoding.EncodeToString([]byte(`{"x":1}`)),
		"signatures":  []map[string]string{{"keyid": "sha256:00", "sig": base64.StdEncoding.EncodeToString([]byte("sig"))}},
	})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return b, "sha256:" + hex.EncodeToString(sum[:])
}

func TestFetchSupportingForwardsProvenanceAndVerifiedEvaluation(t *testing.T) {
	prov, provD := envelopeOf(t, admission.ProvenancePayloadType)
	ve, veD := envelopeOf(t, admission.VerifiedEvaluationPayloadType)
	store := fakeEvidenceStore{map[string][]byte{provD: prov, veD: ve}}
	vref := registry.SkillVersionRef{Namespace: "ns", Name: "demo", Version: "1.0.0"}
	sup, err := fetchSupporting(context.Background(), store, vref, map[string]string{"provenance": provD, "evaluation": veD, "evidence": "sha256:ff"}, admission.Subject{})
	if err != nil {
		t.Fatalf("fetchSupporting: %v", err)
	}
	if string(sup.Provenance) != string(prov) {
		t.Fatalf("provenance not forwarded unchanged")
	}
	if string(sup.VerifiedEvaluation) != string(ve) {
		t.Fatalf("verified evaluation not forwarded unchanged")
	}
	// An index without an evaluation forwards none (skgate then DENYs under require_evaluation).
	sup, err = fetchSupporting(context.Background(), store, vref, map[string]string{"provenance": provD}, admission.Subject{})
	if err != nil || sup.VerifiedEvaluation != nil {
		t.Fatalf("no evaluation reference must forward no evaluation: %v %v", err, sup.VerifiedEvaluation)
	}
}

func TestFetchSupportingRefusesAReplacedOrMistypedVerifiedEvaluation(t *testing.T) {
	ve, veD := envelopeOf(t, admission.VerifiedEvaluationPayloadType)
	prov, provD := envelopeOf(t, admission.ProvenancePayloadType)
	vref := registry.SkillVersionRef{Namespace: "ns", Name: "demo", Version: "1.0.0"}
	cases := map[string]struct {
		store fakeEvidenceStore
		refs  map[string]string
	}{
		// The registry announces one digest and serves other bytes under it.
		"digest mismatch": {fakeEvidenceStore{map[string][]byte{veD: append(append([]byte{}, ve...), ' ')}}, map[string]string{"evaluation": veD}},
		// A provenance envelope announced as the evaluation.
		"wrong payload type": {fakeEvidenceStore{map[string][]byte{provD: prov}}, map[string]string{"evaluation": provD}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			sup, err := fetchSupporting(context.Background(), c.store, vref, c.refs, admission.Subject{})
			if err == nil {
				t.Fatalf("accepted: %+v", sup)
			}
		})
	}
}
