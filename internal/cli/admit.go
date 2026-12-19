package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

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
	dir, derr := admission.EvidenceDirFromEnv(environment)
	if derr != nil {
		return nil, environment, &AdmissionError{Message: derr.Error()}
	}
	// Production path: resolve by policy through the registry, fetch the signed evidence by digest, verify it locally. The manual evidence
	// directory is an explicit test/offline option only (refused in production, needs an opt-in) and is consulted only when the registry
	// cannot serve evidence at all; a registry that answers (even with a refusal) is final.
	ev := admission.Chain{forgeEvidence{cfg: cfg, environment: environment}}
	if dir != "" {
		fmt.Fprintf(cmd.ErrOrStderr(), "WARNING: evidence is read from %s (%s): test/offline option, not a production path\n", admission.EnvEvidenceDir, dir)
		ev = append(ev, admission.DirEvidence{Dir: dir})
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

// forgeEvidence fetches the signed security-evidence DSSE envelope from a SkillForge registry by digest and verifies it locally:
//
//	resolve the pinned version by the registry's verified-evidence policy -> the registry must answer with the lockfile's package digest and an
//	evidence reference -> GET the envelope by that digest with the consumer credentials -> sha256(bytes) == digest, DSSE signature by a locally
//	trusted evidence key, signed subject == pin, not expired.
//
// The unmodified bytes are then forwarded to skgate. Every HTTP answer (401/403/404/409/410/...) is final: only a registry without the evidence
// capability yields ErrNoEvidence, and only a transport failure yields ErrUnavailable.
type forgeEvidence struct {
	cfg         *config.Config
	environment string
}

func (f forgeEvidence) Evidence(ctx context.Context, s admission.Subject) (json.RawMessage, error) {
	src := s.Source
	if src == "" {
		src = f.cfg.DefaultRegistry
	}
	if src == "" || src == "local" {
		return nil, admission.ErrNoEvidence
	}
	reg, err := registry.New(src, f.cfg)
	if err != nil {
		return nil, fmt.Errorf("registry for evidence: %w", err)
	}
	er, ok := reg.(registry.EvidenceRegistry)
	if !ok {
		return nil, admission.ErrNoEvidence
	}
	keys, err := admission.EvidenceKeysFor(f.environment, time.Now())
	if err != nil {
		return nil, err
	}
	ref := registry.SkillRef{Namespace: s.Namespace, Name: s.Name}
	res, err := er.ResolveVerified(ctx, ref, s.Version)
	if err != nil {
		return nil, wrapForgeErr(err)
	}
	if res.Version != s.Version {
		return nil, fmt.Errorf("registry resolved %s to version %s, not the pinned version", s, res.Version)
	}
	if res.SHA256 != s.Digest {
		return nil, fmt.Errorf("registry resolves %s to package sha256:%s, the lockfile pins sha256:%s", s, res.SHA256, s.Digest)
	}
	body, err := er.FetchEvidence(ctx, registry.SkillVersionRef{Namespace: s.Namespace, Name: s.Name, Version: s.Version}, res.EvidenceDigest)
	if err != nil {
		return nil, wrapForgeErr(err)
	}
	if err := admission.VerifyEvidenceDelivery(body, res.EvidenceDigest, s.Digest, keys, time.Now()); err != nil {
		return nil, fmt.Errorf("evidence delivered for %s is refused: %w", s, err)
	}
	return json.RawMessage(body), nil
}

// Bundle implements admission.BundleProvider: the evidence as Evidence delivers it, plus the signed provenance the same registry holds for the
// same version (current.provenance of the evidence index), fetched by digest and checked against that digest. A registry without an evidence
// index forwards no provenance; skgate then refuses under a policy that requires one (fail closed). The Verified Evaluation has no registry
// transport in the skillspec registry API yet and is not delivered by this source.
func (f forgeEvidence) Bundle(ctx context.Context, s admission.Subject) (json.RawMessage, admission.Supporting, error) {
	ev, err := f.Evidence(ctx, s)
	if err != nil {
		return nil, admission.Supporting{}, err
	}
	src := s.Source
	if src == "" {
		src = f.cfg.DefaultRegistry
	}
	reg, err := registry.New(src, f.cfg)
	if err != nil {
		return nil, admission.Supporting{}, fmt.Errorf("registry for evidence: %w", err)
	}
	idx, ok := reg.(registry.EvidenceIndexRegistry)
	er, ok2 := reg.(registry.EvidenceRegistry)
	if !ok || !ok2 {
		return ev, admission.Supporting{}, nil
	}
	vref := registry.SkillVersionRef{Namespace: s.Namespace, Name: s.Name, Version: s.Version}
	refs, err := idx.ListEvidence(ctx, vref)
	if err != nil {
		if errors.Is(err, registry.ErrUnsupported) {
			return ev, admission.Supporting{}, nil
		}
		return nil, admission.Supporting{}, wrapForgeErr(err)
	}
	var sup admission.Supporting
	if d := refs["provenance"]; d != "" {
		body, err := er.FetchEvidence(ctx, vref, d)
		if err != nil {
			return nil, admission.Supporting{}, wrapForgeErr(err)
		}
		if err := admission.VerifyDigest(body, d); err != nil {
			return nil, admission.Supporting{}, fmt.Errorf("provenance delivered for %s is refused: %w", s, err)
		}
		if err := admission.ValidateSupportingEnvelope(body, admission.ProvenancePayloadType); err != nil {
			return nil, admission.Supporting{}, fmt.Errorf("provenance delivered for %s is refused: %w", s, err)
		}
		sup.Provenance = json.RawMessage(body)
	}
	return ev, sup, nil
}

func wrapForgeErr(err error) error {
	if errors.Is(err, registry.ErrTransport) {
		return fmt.Errorf("%w: %v", admission.ErrUnavailable, err)
	}
	return err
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
