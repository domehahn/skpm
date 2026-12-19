package admission

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// EvidenceProvider returns the signed DSSE security-evidence envelope that was delivered with the package (registry attestation,
// evidence directory). It must return ErrNoEvidence when there is none and an error wrapping ErrUnavailable when the source cannot be reached.
type EvidenceProvider interface {
	Evidence(ctx context.Context, s Subject) (json.RawMessage, error)
}

// Gate admits subjects through skgate: evidence -> evaluate -> signature/binding/expiry checks -> status re-check.
type Gate struct {
	Client      *Client
	Evidence    EvidenceProvider
	Environment string
	// RecordDir stores the last verified decision per digest and environment for the offline max-age policy. Empty disables the records.
	RecordDir string
	// OfflineMaxAge > 0 allows a previously verified, unexpired, never-refused decision to be reused when skgate or the evidence source is
	// unreachable, if its last successful status check is at most this old. 0 (default) means: unreachable -> refuse.
	OfflineMaxAge time.Duration
	Now           func() time.Time
}

var hexDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (g *Gate) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

// Admit implements Admitter. Any error means: do not install.
func (g *Gate) Admit(ctx context.Context, s Subject) (*Admitted, error) {
	if g == nil || g.Client == nil || g.Evidence == nil {
		return nil, errors.New("admission gate is not configured")
	}
	if !hexDigest.MatchString(s.Digest) {
		return nil, fmt.Errorf("%s: lockfile pin has no valid sha256 digest; refusing to admit an unpinned package", s)
	}
	if g.Environment == "" {
		return nil, errors.New("admission environment is empty")
	}
	adm, err := g.admitOnline(ctx, s)
	if err == nil {
		return adm, nil
	}
	var refused *RefusedError
	if errors.As(err, &refused) {
		if refused.Revoked {
			g.dropRecord(s)
		}
		return nil, err
	}
	if errors.Is(err, ErrUnavailable) && g.OfflineMaxAge > 0 {
		if off, oerr := g.admitOffline(s); oerr == nil {
			return off, nil
		} else {
			return nil, fmt.Errorf("%w (offline fallback refused: %v)", err, oerr)
		}
	}
	return nil, err
}

func (g *Gate) admitOnline(ctx context.Context, s Subject) (*Admitted, error) {
	ev, sup, err := bundleOf(ctx, g.Evidence, s)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", s, err)
	}
	v, err := g.Client.EvaluateWith(ctx, s, g.Environment, ev, sup)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", s, err)
	}
	if err := g.Client.CheckStatus(ctx, v.Payload); err != nil {
		return nil, fmt.Errorf("%s: %w", s, err)
	}
	g.writeRecord(s, v)
	env := v.Envelope
	return &Admitted{DecisionID: v.Payload.DecisionID, ExpiresAt: v.Payload.Expiry(), Environment: g.Environment,
		TreeDigest: v.Payload.BoundTreeDigest(), EvidenceTreeDigest: v.EvidenceTreeDigest, Decision: &env, GateProduction: v.GateProduction}, nil
}

type record struct {
	Subject    string   `json:"subject"`
	Digest     string   `json:"digest"`
	Env        string   `json:"environment"`
	Decision   Envelope `json:"decision"`
	VerifiedAt string   `json:"status_verified_at"`
}

func (g *Gate) recordPath(s Subject) string {
	if g.RecordDir == "" {
		return ""
	}
	env := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, g.Environment)
	return filepath.Join(g.RecordDir, s.Digest+"."+env+".json")
}

func (g *Gate) writeRecord(s Subject, v *Verified) {
	p := g.recordPath(s)
	if p == "" || g.OfflineMaxAge <= 0 {
		return
	}
	data, err := json.Marshal(record{Subject: s.String(), Digest: s.FullDigest(), Env: g.Environment, Decision: v.Envelope, VerifiedAt: g.now().UTC().Format(time.RFC3339)})
	if err != nil || os.MkdirAll(g.RecordDir, 0o700) != nil {
		return
	}
	tmp := p + ".part"
	if os.WriteFile(tmp, data, 0o600) == nil {
		if os.Rename(tmp, p) != nil {
			_ = os.Remove(tmp)
		}
	}
}

func (g *Gate) dropRecord(s Subject) {
	if p := g.recordPath(s); p != "" {
		_ = os.Remove(p)
	}
}

// admitOffline re-verifies the stored decision from scratch (signature, digest, environment, expiry) and requires the last successful
// status check to be recent enough. The record file is not trusted for anything but the envelope and the time of the last status check.
func (g *Gate) admitOffline(s Subject) (*Admitted, error) {
	p := g.recordPath(s)
	if p == "" {
		return nil, errors.New("no decision record store")
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, errors.New("no previously verified decision for this digest and environment")
	}
	var rec record
	if err := decodeStrict(data, &rec); err != nil {
		return nil, errors.New("decision record is unreadable")
	}
	now := g.now()
	payload, err := VerifyDecision(rec.Decision, g.Client.keys, now)
	if err != nil {
		return nil, err
	}
	if err := payload.Expect(s.FullDigest(), g.Environment); err != nil {
		return nil, err
	}
	at, err := time.Parse(time.RFC3339, rec.VerifiedAt)
	if err != nil {
		return nil, errors.New("decision record has no valid status check time")
	}
	age := now.Sub(at)
	if age < 0 || age > g.OfflineMaxAge {
		return nil, fmt.Errorf("last successful revocation check is %s old, offline max age is %s", age.Round(time.Second), g.OfflineMaxAge)
	}
	env := rec.Decision
	return &Admitted{DecisionID: payload.DecisionID, ExpiresAt: payload.Expiry(), Environment: g.Environment, Offline: true,
		TreeDigest: payload.BoundTreeDigest(), Decision: &env}, nil
}
