package admission

import (
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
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

// strictSemVer is the SemVer 2.0.0 grammar without build metadata: skillspec docs/prerelease.md (contract version 1) section 1 refuses build
// metadata everywhere, and a leading "v" is not part of a skill version.
var strictSemVer = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?$`)

// VersionDecision applies skillspec docs/prerelease.md sections 1-3 to an install: "" when the version may be installed, otherwise the
// reason code (SKPM-VERSION-MISSING, SKPM-VERSION-INVALID, SKPM-PRERELEASE-IN-PRODUCTION, SKPM-PRERELEASE-NOT-AUTHORIZED).
func VersionDecision(version, environment string, production bool, authorized []string) string {
	prod := production || IsProduction(environment)
	if version == "" {
		if prod {
			return "SKPM-VERSION-MISSING"
		}
		return ""
	}
	m := strictSemVer.FindStringSubmatch(version)
	switch {
	case m == nil:
		return "SKPM-VERSION-INVALID"
	case m[4] != "" && prod:
		return "SKPM-PRERELEASE-IN-PRODUCTION"
	case m[4] != "" && !slices.Contains(authorized, environment):
		return "SKPM-PRERELEASE-NOT-AUTHORIZED"
	}
	return ""
}

// CheckPrerelease refuses a version that the pre-release contract does not allow for this admission: a pre-release unless the admission was
// for an explicitly authorized non-production environment, and any version that is not strict SemVer 2.0.0 without build metadata. It runs
// after the gate (skgate enforces the same rule with assurance.prerelease_environments) and also covers the development bypass. A gate that
// signed production=true, or an environment named like production, never takes a pre-release.
func CheckPrerelease(version string, adm *Admitted) error {
	if adm == nil {
		if m := strictSemVer.FindStringSubmatch(version); m != nil && m[4] == "" {
			return nil
		}
		return fmt.Errorf("version %q: no admission decision (SKPM-VERSION-INVALID or pre-release without admission)", version)
	}
	allowed, err := PrereleaseEnvironments()
	if err != nil {
		return err
	}
	production := adm.GateProduction != nil && *adm.GateProduction
	switch code := VersionDecision(version, adm.Environment, production, allowed); code {
	case "":
		return nil
	case "SKPM-PRERELEASE-IN-PRODUCTION":
		return fmt.Errorf("pre-release %s refused: production installs stable versions only (%s)", version, code)
	case "SKPM-PRERELEASE-NOT-AUTHORIZED":
		return fmt.Errorf("pre-release %s refused: environment %q is not authorized for pre-releases (%s) (%s)", version, adm.Environment, EnvPrereleaseEnvironments, code)
	case "SKPM-VERSION-MISSING":
		return fmt.Errorf("production install without a version (%s)", code)
	default:
		return fmt.Errorf("version %q refused: a skill version is strict SemVer 2.0.0 without build metadata or a leading v (%s)", version, code)
	}
}
