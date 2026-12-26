package admission_test

import (
	"context"
	"errors"
	"testing"

	"github.com/domehahn/skpm/v2/internal/admission"
	"github.com/domehahn/skpm/v2/tests/testutil/fakegate"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Artifact kind (skgate docs/DECISION_CONTRACT.md "Artifact kind"): skpm admits packages to install them as skills. A decision that admits
// the package as a hook is correctly signed and still authorizes no skill install.
func TestHookDecisionIsNeverASkillAdmission(t *testing.T) {
	g := fakegate.New(t)
	g.Payload = func(p map[string]any) { p["artifact_kind"] = "hook" }
	g.Outer = func(o map[string]any) { o["artifact_kind"] = "hook" }
	_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
	require.Error(t, err)
	var refused *admission.RefusedError
	require.True(t, errors.As(err, &refused), "want a RefusedError, got %T %v", err, err)
	assert.Contains(t, err.Error(), "admitted it as a hook")
}

func TestArtifactKindOfDecisionFailsClosed(t *testing.T) {
	cases := map[string]struct {
		payload, outer, v11 func(map[string]any)
		want                string
	}{
		"signed hook, response says nothing":      {payload: func(p map[string]any) { p["artifact_kind"] = "hook" }, want: "artifact_kind of the response differs"},
		"response says hook, signed says nothing": {outer: func(o map[string]any) { o["artifact_kind"] = "hook" }, want: "artifact_kind of the response differs"},
		"explicit skill is not a canonical encoding": {payload: func(p map[string]any) { p["artifact_kind"] = "skill" }, outer: func(o map[string]any) { o["artifact_kind"] = "skill" },
			want: "unknown artifact_kind"},
		"unknown kind": {payload: func(p map[string]any) { p["artifact_kind"] = "plugin" }, outer: func(o map[string]any) { o["artifact_kind"] = "plugin" },
			want: "unknown artifact_kind"},
		"kind of the wrong type":        {payload: func(p map[string]any) { p["artifact_kind"] = true }, want: "decision payload"},
		"v1.1 says hook, v1 says skill": {v11: func(p map[string]any) { p["artifact_kind"] = "hook" }, want: "differs from the v1 decision"},
		"v1.1 unknown kind":             {v11: func(p map[string]any) { p["artifact_kind"] = "plugin" }, want: "signed_decision_v1_1"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			g := fakegate.New(t)
			g.Payload, g.Outer = c.payload, c.outer
			if c.v11 != nil {
				g.V11, g.V11Production, g.V11Payload = true, true, c.v11
			}
			_, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
			require.Error(t, err)
			assert.Contains(t, err.Error(), c.want)
		})
	}
}

// A skill decision carries no artifact_kind member and is admitted exactly as before.
func TestSkillDecisionHasNoArtifactKind(t *testing.T) {
	g := fakegate.New(t)
	g.V11, g.V11Production = true, true
	adm, err := newGate(t, g, goodEvidence).Admit(context.Background(), subj)
	require.NoError(t, err)
	require.NotNil(t, adm.Decision)
}
