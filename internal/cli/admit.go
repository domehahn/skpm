package cli

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/domehahn/skpm/v2/internal/admission"
	"github.com/domehahn/skpm/v2/internal/config"
	"github.com/domehahn/skpm/v2/internal/registry"
	"github.com/spf13/cobra"
)

// globalDevSkipAdmission is the explicit development bypass (--dev-skip-admission). It is refused when the environment is production.
var globalDevSkipAdmission bool

// newAdmitter returns the admission gate every install/update/add/import path must pass. Enforcement is always on: missing configuration is
// an error, never a silent allow. The only exception is the explicit --dev-skip-admission flag, which prints a warning and refuses to run for
// production (environment flag or SKPM_ENVIRONMENT).
func newAdmitter(cmd *cobra.Command, cfg *config.Config, envFlag string) (admission.Admitter, string, error) {
	environment := admission.ResolveEnvironment(envFlag)
	if globalDevSkipAdmission {
		b, err := admission.NewDevBypass(envFlag, func(msg string) { fmt.Fprintln(cmd.ErrOrStderr(), msg) })
		if err != nil {
			return nil, environment, &AdmissionError{Message: err.Error()}
		}
		return b, environment, nil
	}
	ev := admission.Chain{
		admission.DirEvidence{Dir: envOr(admission.EnvEvidenceDir)},
		registryEvidence{cfg: cfg},
	}
	g, err := admission.NewGateFromEnv(environment, cfg.CacheDir, ev)
	if err != nil {
		return nil, environment, &AdmissionError{Message: fmt.Sprintf("admission is mandatory and not usable: %v", err)}
	}
	return g, environment, nil
}

func envOr(name string) string {
	return strings.TrimSpace(os.Getenv(name))
}

// registryEvidence fetches the signed security-evidence DSSE envelope the registry serves as an attestation of the exact version.
type registryEvidence struct{ cfg *config.Config }

func (r registryEvidence) Evidence(ctx context.Context, s admission.Subject) (json.RawMessage, error) {
	src := s.Source
	if src == "" {
		src = r.cfg.DefaultRegistry
	}
	if src == "" || src == "local" {
		return nil, admission.ErrNoEvidence
	}
	reg, err := registry.New(src, r.cfg)
	if err != nil {
		return nil, fmt.Errorf("registry for evidence: %w", err)
	}
	ar, ok := reg.(registry.AttestationRegistry)
	if !ok {
		return nil, admission.ErrNoEvidence
	}
	recs, err := ar.ListAttestations(ctx, registry.SkillVersionRef{Namespace: s.Namespace, Name: s.Name, Version: s.Version})
	if err != nil {
		if strings.Contains(err.Error(), "HTTP 4") || strings.Contains(err.Error(), "does not support") {
			return nil, fmt.Errorf("%w: %v", admission.ErrNoEvidence, err)
		}
		return nil, fmt.Errorf("%w: %v", admission.ErrUnavailable, err)
	}
	var found json.RawMessage
	for _, rec := range recs {
		if rec.Digest != "" && strings.TrimPrefix(rec.Digest, "sha256:") != s.Digest {
			continue
		}
		if admission.ValidateEvidenceEnvelope(rec.Predicate) != nil || !evidenceSubjectIs(rec.Predicate, s.Digest) {
			continue
		}
		found = rec.Predicate // the latest matching record wins
	}
	if found == nil {
		return nil, admission.ErrNoEvidence
	}
	return found, nil
}

// evidenceSubjectIs is a cheap pre-filter (skgate performs the authoritative check): the signed payload must name the pinned digest.
func evidenceSubjectIs(envJSON []byte, digest string) bool {
	var env admission.Envelope
	if json.Unmarshal(envJSON, &env) != nil {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return false
	}
	var p struct {
		Subject struct {
			Digest string `json:"digest"`
		} `json:"subject"`
	}
	if json.Unmarshal(raw, &p) != nil {
		return false
	}
	return strings.TrimPrefix(p.Subject.Digest, "sha256:") == digest
}

var errNoLocalAdmission = errors.New("this source carries no package digest or signed evidence and cannot be admitted")

// requireDevBypass is for sources that cannot be admitted at all (a local directory or a git ref has no package digest and no signed
// evidence). They are refused unless the explicit, non-production development bypass is given.
func requireDevBypass(cmd *cobra.Command, envFlag, what string) error {
	if !globalDevSkipAdmission {
		return &AdmissionError{Message: fmt.Sprintf("%s: %v; use a registry package, or --dev-skip-admission for local development (never in production)", what, errNoLocalAdmission)}
	}
	b, err := admission.NewDevBypass(envFlag, func(m string) { fmt.Fprintln(cmd.ErrOrStderr(), m) })
	if err != nil {
		return &AdmissionError{Message: err.Error()}
	}
	_, _ = b.Admit(cmd.Context(), admission.Subject{Name: what})
	return nil
}
