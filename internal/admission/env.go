package admission

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Environment variables. SKPM_ADMISSION_ENFORCE no longer exists: enforcement is always on.
const (
	EnvURL           = "SKPM_ADMISSION_URL"
	EnvTokenFile     = "SKPM_ADMISSION_TOKEN_FILE"
	EnvToken         = "SKPM_ADMISSION_TOKEN"
	EnvTrustedKeys   = "SKPM_ADMISSION_TRUSTED_KEYS_FILE"
	EnvTimeout       = "SKPM_ADMISSION_TIMEOUT"
	EnvOfflineMaxAge = "SKPM_ADMISSION_OFFLINE_MAX_AGE"
	EnvEvidenceDir   = "SKPM_EVIDENCE_DIR"
	EnvEnvironment   = "SKPM_ENVIRONMENT"
	EnvEnforceLegacy = "SKPM_ADMISSION_ENFORCE"
)

// IsProduction reports whether an environment name denotes production.
func IsProduction(env string) bool {
	switch strings.ToLower(strings.TrimSpace(env)) {
	case "production", "prod":
		return true
	}
	return false
}

// ResolveEnvironment returns the target environment: the flag value, else SKPM_ENVIRONMENT, else "development".
func ResolveEnvironment(flag string) string {
	if strings.TrimSpace(flag) != "" {
		return strings.TrimSpace(flag)
	}
	if v := strings.TrimSpace(os.Getenv(EnvEnvironment)); v != "" {
		return v
	}
	return "development"
}

// ProductionContext is true if the flag or SKPM_ENVIRONMENT names production, so omitting --environment cannot dodge the bypass refusal.
func ProductionContext(flagEnv string) bool {
	return IsProduction(flagEnv) || IsProduction(os.Getenv(EnvEnvironment))
}

// NewGateFromEnv builds the enforcing gate from the environment. All of URL, token and trusted keys are mandatory.
func NewGateFromEnv(environment, cacheDir string, ev EvidenceProvider) (*Gate, error) {
	if v, ok := os.LookupEnv(EnvEnforceLegacy); ok {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "1", "true", "yes", "on":
			// harmless: enforcement is always on
		default:
			return nil, fmt.Errorf("%s=%q: the non-enforcing mode was removed; admission is always enforced (see docs/ADMISSION.md for the explicit development bypass)", EnvEnforceLegacy, v)
		}
	}
	token := ""
	if f := os.Getenv(EnvTokenFile); f != "" {
		t, err := ReadTokenFile(f)
		if err != nil {
			return nil, err
		}
		token = t
	} else {
		token = os.Getenv(EnvToken)
	}
	keyFile := os.Getenv(EnvTrustedKeys)
	if keyFile == "" {
		return nil, fmt.Errorf("no trusted skgate decision keys configured (%s)", EnvTrustedKeys)
	}
	keys, err := LoadTrustedKeys(keyFile)
	if err != nil {
		return nil, err
	}
	var timeout time.Duration
	if v := os.Getenv(EnvTimeout); v != "" {
		timeout, err = time.ParseDuration(v)
		if err != nil || timeout <= 0 {
			return nil, fmt.Errorf("%s: invalid duration", EnvTimeout)
		}
	}
	var maxAge time.Duration
	if v := os.Getenv(EnvOfflineMaxAge); v != "" {
		maxAge, err = time.ParseDuration(v)
		if err != nil || maxAge < 0 {
			return nil, fmt.Errorf("%s: invalid duration", EnvOfflineMaxAge)
		}
	}
	c, err := NewClient(Config{BaseURL: os.Getenv(EnvURL), Token: token, Keys: keys, Timeout: timeout})
	if err != nil {
		return nil, err
	}
	g := &Gate{Client: c, Evidence: ev, Environment: environment, OfflineMaxAge: maxAge}
	if cacheDir != "" {
		g.RecordDir = filepath.Join(cacheDir, "admission")
	}
	return g, nil
}

// DevBypass is the explicit development bypass. It admits everything and says so; it refuses to exist for a production environment.
type DevBypass struct {
	Environment string
	Warn        func(string)
}

// NewDevBypass returns the bypass admitter, or an error if the environment (flag or SKPM_ENVIRONMENT) is production.
func NewDevBypass(flagEnv string, warn func(string)) (*DevBypass, error) {
	if ProductionContext(flagEnv) {
		return nil, errors.New("--dev-skip-admission is refused in a production environment")
	}
	return &DevBypass{Environment: ResolveEnvironment(flagEnv), Warn: warn}, nil
}

func (b *DevBypass) Admit(_ context.Context, s Subject) (*Admitted, error) {
	if b.Warn != nil {
		b.Warn(fmt.Sprintf("WARNING: admission bypassed for %s (--dev-skip-admission, development only); no skgate decision was checked", s))
	}
	return &Admitted{Environment: b.Environment, Bypassed: true}, nil
}

// DirEvidence reads <dir>/<digest-hex>.json: a signed security-evidence DSSE envelope delivered out of band (air-gapped, local import).
type DirEvidence struct{ Dir string }

func (d DirEvidence) Evidence(_ context.Context, s Subject) (json.RawMessage, error) {
	if d.Dir == "" {
		return nil, ErrNoEvidence
	}
	f, err := os.Open(filepath.Join(d.Dir, s.Digest+".json"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNoEvidence
		}
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBody+1))
	if err != nil || len(data) > maxBody {
		return nil, errors.New("evidence file unreadable or too large")
	}
	if err := ValidateEvidenceEnvelope(data); err != nil {
		return nil, err
	}
	return json.RawMessage(data), nil
}

// ValidateEvidenceEnvelope checks that data is a DSSE envelope of the skil security evidence type. Trust is established by skgate, not here.
func ValidateEvidenceEnvelope(data []byte) error {
	var env Envelope
	if err := decodeStrict(data, &env); err != nil {
		return fmt.Errorf("evidence is not a DSSE envelope: %w", err)
	}
	if env.PayloadType != EvidencePayloadType {
		return fmt.Errorf("evidence payloadType %q is not %q", env.PayloadType, EvidencePayloadType)
	}
	if env.Payload == "" || len(env.Signatures) == 0 {
		return errors.New("evidence envelope is unsigned")
	}
	return nil
}

// Chain tries providers in order and returns the first envelope. A provider answering ErrNoEvidence passes to the next one; any other
// error stops the chain (fail closed).
type Chain []EvidenceProvider

func (c Chain) Evidence(ctx context.Context, s Subject) (json.RawMessage, error) {
	for _, p := range c {
		ev, err := p.Evidence(ctx, s)
		if err == nil {
			return ev, nil
		}
		if !errors.Is(err, ErrNoEvidence) {
			return nil, err
		}
	}
	return nil, ErrNoEvidence
}
