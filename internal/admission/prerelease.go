package admission

import (
	"fmt"
	"os"
	"slices"
	"strings"

	"golang.org/x/mod/semver"
)

// EnvPrereleaseEnvironments lists (comma separated) the NON-production environments in which a SemVer pre-release may be installed
// (skillspec docs/package-layout.md, Versioning: pre-releases only in explicitly authorized non-production environments). Naming a production
// environment there is a configuration error, never ignored.
const EnvPrereleaseEnvironments = "SKPM_PRERELEASE_ENVIRONMENTS"

// PrereleaseEnvironments parses SKPM_PRERELEASE_ENVIRONMENTS.
func PrereleaseEnvironments() ([]string, error) {
	var out []string
	for _, e := range strings.Split(os.Getenv(EnvPrereleaseEnvironments), ",") {
		if e = strings.TrimSpace(e); e == "" {
			continue
		}
		if IsProduction(e) {
			return nil, fmt.Errorf("%s names %q: a production environment can never be authorized for pre-releases", EnvPrereleaseEnvironments, e)
		}
		out = append(out, e)
	}
	return out, nil
}

// CheckPrerelease refuses a pre-release version unless the admission was for an explicitly authorized non-production environment. It runs
// after the gate (skgate enforces the same rule with assurance.prerelease_environments) and also covers the development bypass. A gate that
// signed production=true, or an environment named like production, never takes a pre-release.
func CheckPrerelease(version string, adm *Admitted) error {
	if semver.Prerelease("v"+strings.TrimPrefix(version, "v")) == "" {
		return nil
	}
	if adm == nil {
		return fmt.Errorf("pre-release %s: no admission decision", version)
	}
	if (adm.GateProduction != nil && *adm.GateProduction) || IsProduction(adm.Environment) {
		return fmt.Errorf("pre-release %s refused: production installs stable versions only (SKPM-PRERELEASE-IN-PRODUCTION)", version)
	}
	allowed, err := PrereleaseEnvironments()
	if err != nil {
		return err
	}
	if !slices.Contains(allowed, adm.Environment) {
		return fmt.Errorf("pre-release %s refused: environment %q is not authorized for pre-releases (%s) (SKPM-PRERELEASE-NOT-AUTHORIZED)", version, adm.Environment, EnvPrereleaseEnvironments)
	}
	return nil
}
