package registry_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/domehahn/skpm/v2/internal/config"
	"github.com/domehahn/skpm/v2/internal/registry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const provDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

func TestSkillForgeEvidenceIndexListsCurrentReferences(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/v1/skills/ns/demo/versions/1.0.0/evidence", r.URL.Path)
		writeJSON(w, map[string]any{"current": map[string]any{"provenance": map[string]any{"digest": provDigest}}})
	}))
	defer srv.Close()
	refs, err := skillForgeReg(t, srv).ListEvidence(context.Background(), registry.SkillVersionRef{Namespace: "ns", Name: "demo", Version: "1.0.0"})
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"provenance": provDigest}, refs)
}

func TestEvidenceIndexRefusesMalformedDigestsAndHTTPErrors(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"malformed digest": func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, map[string]any{"current": map[string]any{"provenance": map[string]any{"digest": "md5:abc"}}})
		},
		"410 withdrawn": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusGone) },
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(h)
			defer srv.Close()
			_, err := skillForgeReg(t, srv).ListEvidence(context.Background(), registry.SkillVersionRef{Namespace: "ns", Name: "demo", Version: "1.0.0"})
			require.Error(t, err)
			assert.NotErrorIs(t, err, registry.ErrUnsupported)
		})
	}
}

func TestEvidenceIndexWithoutEndpointIsUnsupported(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	reg := registry.NewGenericHTTPRegistry("plain", config.RegistryConfig{Type: "generic-http", URL: srv.URL, Endpoints: map[string]string{}})
	_, err := reg.ListEvidence(context.Background(), registry.SkillVersionRef{Namespace: "ns", Name: "demo", Version: "1.0.0"})
	assert.ErrorIs(t, err, registry.ErrUnsupported)
}
