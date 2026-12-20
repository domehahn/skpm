package cli_test

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/domehahn/skpm/v2/internal/cli"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A registry trust refusal (SkillForge 409 VERSION_NOT_ELIGIBLE / 410 VERSION_WITHDRAWN) is reported as an integrity failure (exit 5), before
// anything is downloaded, and never as a user error.
func TestAddRegistryTrustRefusalIsIntegrityError(t *testing.T) {
	for _, c := range []struct {
		status int
		code   string
	}{{http.StatusConflict, "VERSION_NOT_ELIGIBLE"}, {http.StatusGone, "VERSION_WITHDRAWN"}} {
		t.Run(c.code, func(t *testing.T) {
			downloads := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if filepath.Base(r.URL.Path) == "download" {
					downloads++
				}
				w.WriteHeader(c.status)
				fmt.Fprintf(w, `{"error":{"code":%q,"message":"refused"}}`, c.code)
			}))
			defer srv.Close()
			project := t.TempDir()
			t.Chdir(project)
			cfgDir := filepath.Join(project, "xdg")
			require.NoError(t, os.MkdirAll(filepath.Join(cfgDir, "skpm"), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(cfgDir, "skpm", "config.yaml"), []byte(
				"default_registry: forge\nregistries:\n  forge:\n    type: skillforge\n    url: "+srv.URL+"\n    namespace: acme\n"), 0o600))
			t.Setenv("XDG_CONFIG_HOME", cfgDir)
			t.Setenv("HOME", t.TempDir())
			t.Setenv("SKPM_CACHE_DIR", t.TempDir())

			_, _, err := run(t, "add", "acme/demo@1.0.0")
			require.Error(t, err)
			var ie *cli.IntegrityError
			assert.True(t, errors.As(err, &ie), "want IntegrityError (exit 5), got %T: %v", err, err)
			assert.Contains(t, err.Error(), c.code)
			assert.Zero(t, downloads)
		})
	}
}
