package cli

import (
	"fmt"

	"github.com/domehahn/skpm/v2/internal/cache"
	"github.com/domehahn/skpm/v2/internal/config"
	"github.com/domehahn/skpm/v2/internal/installer"
	"github.com/domehahn/skpm/v2/internal/registry"
)

// newInstaller is installer.New with each configured registry's TLS material (CA bundle, mTLS client identity) applied to the downloads
// of skills locked from that registry, so an install from a registry that requires a client certificate uses the same scoped identity as
// resolve and pull (ADP-E06-R007). Invalid material is a user error, never a fallback to an unauthenticated client.
func newInstaller(cfg *config.Config, c *cache.Cache) (*installer.Installer, error) {
	ins := installer.New(c)
	if cfg == nil {
		return ins, nil
	}
	for name, rc := range cfg.Registries {
		if rc.TLS.CAFile == "" && rc.TLS.CertFile == "" && rc.TLS.KeyFile == "" {
			continue
		}
		hc, err := registry.ClientFor(name, rc)
		if err != nil {
			return nil, &UserError{Message: fmt.Sprintf("registry tls: %v", err)}
		}
		ins.WithSourceClient(name, hc)
	}
	return ins, nil
}
