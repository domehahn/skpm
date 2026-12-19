package registry_test

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/domehahn/skpm/v2/internal/registry"
	"github.com/domehahn/skpm/v2/internal/skill"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeArtifact(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "a.zip")
	require.NoError(t, os.WriteFile(p, []byte("zip-bytes"), 0o600))
	return p
}

func TestSkillForgePublishForwardsProvenanceByteForByte(t *testing.T) {
	envelope := []byte(`{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[]}`)
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("X-SkillForge-Provenance")
		w.WriteHeader(http.StatusCreated)
		writeJSON(w, map[string]any{"name": "s", "version": "1.0.0"})
	}))
	defer srv.Close()

	_, err := skillForgeReg(t, srv).Publish(context.Background(), registry.PublishRequest{
		ArtifactPath: writeArtifact(t), Manifest: skill.SkillManifest{Name: "s", Version: "1.0.0"}, SHA256: "00", PackageType: "zip", Provenance: envelope,
	})
	require.NoError(t, err)
	dec, err := base64.StdEncoding.DecodeString(got)
	require.NoError(t, err)
	assert.Equal(t, envelope, dec)
}

func TestSkillForgePublishWithoutProvenanceSendsNoHeader(t *testing.T) {
	seen := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, seen = r.Header["X-Skillforge-Provenance"]
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()
	_, err := skillForgeReg(t, srv).Publish(context.Background(), registry.PublishRequest{
		ArtifactPath: writeArtifact(t), Manifest: skill.SkillManifest{Name: "s", Version: "1.0.0"}, SHA256: "00", PackageType: "zip",
	})
	require.NoError(t, err)
	assert.False(t, seen)
}

func TestGenericPublishRefusesProvenanceItCannotCarry(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }))
	defer srv.Close()
	_, err := genericHTTPReg(t, srv, map[string]string{"publish": "/p/{name}/{version}"}).Publish(context.Background(), registry.PublishRequest{
		ArtifactPath: writeArtifact(t), Manifest: skill.SkillManifest{Name: "s", Version: "1.0.0"}, SHA256: "00", PackageType: "zip", Provenance: []byte("{}"),
	})
	require.Error(t, err)
	assert.True(t, errors.Is(err, registry.ErrUnsupported))
	assert.False(t, called, "a publish whose provenance would be dropped must not be sent")
}

func TestSkillForgeResolveTrustRefusalsAreTyped(t *testing.T) {
	cases := []struct {
		status int
		body   string
		want   error
	}{
		{http.StatusConflict, `{"error":{"code":"VERSION_NOT_ELIGIBLE","message":"version 1.0.0 is not eligible"}}`, registry.ErrNotEligible},
		{http.StatusGone, `{"error":{"code":"VERSION_WITHDRAWN","message":"yanked"}}`, registry.ErrWithdrawn},
	}
	for _, c := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(c.status)
			_, _ = w.Write([]byte(c.body))
		}))
		reg := skillForgeReg(t, srv)
		_, err := reg.Resolve(context.Background(), registry.ResolveRequest{Ref: registry.SkillRef{Namespace: "ns", Name: "s"}, Constraint: "1.0.0"})
		require.Error(t, err)
		assert.ErrorIs(t, err, c.want)
		_, err = reg.ResolveVerified(context.Background(), registry.SkillRef{Namespace: "ns", Name: "s"}, "1.0.0")
		assert.ErrorIs(t, err, c.want)
		srv.Close()
	}
	// Any other refusal stays untyped (e.g. an unknown skill).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":{"code":"NO_MATCHING_VERSION"}}`))
	}))
	defer srv.Close()
	_, err := skillForgeReg(t, srv).Resolve(context.Background(), registry.ResolveRequest{Ref: registry.SkillRef{Namespace: "ns", Name: "s"}, Constraint: "1.0.0"})
	require.Error(t, err)
	assert.False(t, errors.Is(err, registry.ErrNotEligible) || errors.Is(err, registry.ErrWithdrawn))
}
