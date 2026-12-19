package admission_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/domehahn/skpm/v2/internal/admission"
	"github.com/domehahn/skpm/v2/tests/testutil/fakegate"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func envelopeOf(payloadType string) string {
	return `{"payloadType":"` + payloadType + `","payload":"e30=","signatures":[{"keyid":"k","sig":"AA=="}]}`
}

func evidenceDir(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for suffix, body := range files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, hexDigest+suffix), []byte(body), 0o600))
	}
	return dir
}

func evidenceMember(t *testing.T, body []byte) map[string]json.RawMessage {
	t.Helper()
	var req struct {
		Evidence map[string]json.RawMessage `json:"evidence"`
	}
	require.NoError(t, json.Unmarshal(body, &req))
	return req.Evidence
}

// A policy with signatures.required / provenance.required / require_evaluation (every production policy) is only reachable when the signed
// provenance and the Verified Evaluation are forwarded with the evidence. skpm used to send the security evidence alone, so a real production
// skgate answered DENY (SKGATE-SIGNATURE-UNVERIFIED, SKGATE-PROVENANCE-UNVERIFIED) for every package.
func TestSupportingAttestationsAreForwardedUnchanged(t *testing.T) {
	g := fakegate.New(t)
	prov, ve := envelopeOf(admission.ProvenancePayloadType), envelopeOf(admission.VerifiedEvaluationPayloadType)
	dir := evidenceDir(t, map[string]string{".json": envelopeOf(admission.EvidencePayloadType), ".provenance.json": prov, ".verified-evaluation.json": ve})
	gate := newGate(t, g, admission.Chain{admission.DirEvidence{Dir: dir}})
	_, err := gate.Admit(context.Background(), subj)
	require.NoError(t, err)
	ev := evidenceMember(t, g.Requests[0].Body)
	assert.JSONEq(t, prov, string(ev["dsse_envelope"]))
	assert.JSONEq(t, ve, string(ev["verified_evaluation"]))
}

func TestWithoutSupportingFilesNothingExtraIsSent(t *testing.T) {
	g := fakegate.New(t)
	dir := evidenceDir(t, map[string]string{".json": envelopeOf(admission.EvidencePayloadType)})
	gate := newGate(t, g, admission.DirEvidence{Dir: dir})
	_, err := gate.Admit(context.Background(), subj)
	require.NoError(t, err)
	ev := evidenceMember(t, g.Requests[0].Body)
	assert.NotContains(t, ev, "dsse_envelope")
	assert.NotContains(t, ev, "verified_evaluation")
}

func TestMalformedSupportingAttestationRefusesBeforeTheGateIsAsked(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"provenance of the wrong type":    {".provenance.json": envelopeOf(admission.EvidencePayloadType)},
		"unsigned verified evaluation":    {".verified-evaluation.json": `{"payloadType":"` + admission.VerifiedEvaluationPayloadType + `","payload":"e30=","signatures":[]}`},
		"provenance that is not DSSE":     {".provenance.json": `{"predicate":{}}`},
		"non-canonical base64 provenance": {".provenance.json": `{"payloadType":"` + admission.ProvenancePayloadType + `","payload":"e30","signatures":[{"keyid":"k","sig":"AA=="}]}`},
	} {
		t.Run(name, func(t *testing.T) {
			g := fakegate.New(t)
			files[".json"] = envelopeOf(admission.EvidencePayloadType)
			gate := newGate(t, g, admission.Chain{admission.DirEvidence{Dir: evidenceDir(t, files)}})
			_, err := gate.Admit(context.Background(), subj)
			require.Error(t, err)
			assert.Equal(t, 0, g.Count(), "nothing is sent to the gate")
		})
	}
}

func TestVerifyDigestRefusesReplacedBytes(t *testing.T) {
	body := []byte(envelopeOf(admission.ProvenancePayloadType))
	require.Error(t, admission.VerifyDigest(body, "sha256:"+hexDigest))
}
