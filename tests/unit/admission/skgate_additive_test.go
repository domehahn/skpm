package admission_test

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/domehahn/skpm/v2/internal/admission"
	"github.com/domehahn/skpm/v2/tests/testutil/fakegate"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const treeD = "sha256:0dc5d8a2fb332ca98a49a9d5ec09d1bf0c87a6e85a9c9ebac74e35ffdb6f45c8"

// skgate (main and the v1.1 branch) adds unsigned members to the evaluate response. They must not break decoding, and they carry no authority.
func TestAdditiveSkgateMembersAreAccepted(t *testing.T) {
	g := fakegate.New(t)
	g.Additive = true
	g.V11 = true
	g.V11Production = true
	g.TreeDigest = treeD
	g.Payload = func(p map[string]any) { p["tenant"] = "acme" } // signed tenant (skgate v1 payload, omitempty)
	adm, err := newGate(t, g, treeEvidence(treeD)).Admit(context.Background(), subj)
	require.NoError(t, err)
	assert.Equal(t, treeD, adm.TreeDigest)
	assert.Equal(t, treeD, adm.EvidenceTreeDigest)
	require.NotNil(t, adm.GateProduction)
	assert.True(t, *adm.GateProduction)
	require.NotNil(t, adm.Decision)
}

func TestTamperedSignedEnvelopeStillFailsWithAdditiveMembers(t *testing.T) {
	t.Run("v1 payload altered", func(t *testing.T) {
		g := fakegate.New(t)
		g.Additive, g.V11, g.V11Production = true, true, true
		g.Outer = func(o map[string]any) {
			env := o["signed_decision"].(map[string]any)
			raw, _ := base64.StdEncoding.DecodeString(env["payload"].(string))
			env["payload"] = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(raw), `"policy_name":"p"`, `"policy_name":"q"`, 1)))
		}
		_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "signature")
	})
	t.Run("v1.1 payload altered after signing", func(t *testing.T) {
		g := fakegate.New(t)
		g.Additive, g.V11, g.V11Production = true, true, true
		g.V11Outer = func(env map[string]any) {
			raw, _ := base64.StdEncoding.DecodeString(env["payload"].(string))
			env["payload"] = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(raw), `"production":true`, `"production":false`, 1)))
		}
		_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "signed_decision_v1_1")
	})
	t.Run("v1.1 signed by an untrusted key", func(t *testing.T) {
		other := fakegate.New(t)
		g := fakegate.New(t)
		g.V11 = true
		g.V11Outer = func(env map[string]any) {
			env["signatures"].([]map[string]string)[0]["keyid"] = admission.KeyID(other.Pub)
		}
		_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
		require.Error(t, err)
	})
	t.Run("v1.1 describes another decision", func(t *testing.T) {
		g := fakegate.New(t)
		g.V11 = true
		g.V11Payload = func(p map[string]any) { p["decision_id"] = "dec-other" }
		_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "differs")
	})
	t.Run("v1.1 unknown signed member", func(t *testing.T) {
		g := fakegate.New(t)
		g.V11 = true
		g.V11Payload = func(p map[string]any) { p["surprise"] = 1 }
		_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
		require.Error(t, err)
	})
	t.Run("truly unknown unsigned member is still refused", func(t *testing.T) {
		g := fakegate.New(t)
		g.Additive = true
		g.Outer = func(o map[string]any) { o["surprise"] = true }
		_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "is not valid")
	})
}

func TestNonProductionGateRefusedForProductionEnvironment(t *testing.T) {
	g := fakegate.New(t)
	g.V11 = true
	g.V11Production = false
	_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj) // newGate uses environment "production"
	require.Error(t, err)
	assert.Contains(t, err.Error(), "NON-production gate")
}

func TestMalformedEvidenceTreeDigestIsRefused(t *testing.T) {
	g := fakegate.New(t)
	upper := "sha256:" + strings.ToUpper(treeD[7:])
	g.TreeDigest = upper
	_, err := newGate(t, g, treeEvidence(upper)).Admit(context.Background(), subj)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "tree_digest")
}
