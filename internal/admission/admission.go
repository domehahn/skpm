// Package admission is skpm's client for skgate's admission API and Decision Contract v1.
//
// It fails closed: every network error, HTTP error, undecodable body, unknown decision value, unsigned, expired or mismatched decision,
// missing evidence or missing configuration is an error and the caller must abort. There is no non-enforcing mode.
package admission

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/domehahn/skpm/v2/internal/treedigest"
)

// ErrUnavailable marks a failure to reach skgate or the evidence source (transport level). Only these failures may be served from a
// previously verified decision under the offline max-age policy; every other failure is final.
var ErrUnavailable = errors.New("admission service unavailable")

// ErrNoEvidence means no signed security evidence exists for the subject.
var ErrNoEvidence = errors.New("no signed security evidence available")

// RefusedError is a definitive refusal (DENY, REVIEW_REQUIRED, REASSESS_REQUIRED, revoked, quarantined, ...).
type RefusedError struct {
	Msg     string
	Revoked bool // the artifact is revoked or quarantined: cached copies must be purged
}

func (e *RefusedError) Error() string { return e.Msg }

// Subject identifies what is being admitted. Digest is the lowercase hex sha256 pinned in the lockfile (no prefix).
type Subject struct {
	Namespace string
	Name      string
	Version   string
	Source    string
	Digest    string
}

// FullDigest is the "sha256:<hex>" form skgate uses.
func (s Subject) FullDigest() string { return "sha256:" + s.Digest }

func (s Subject) String() string { return s.Name + "@" + s.Version }

// Admitted is the outcome of a successful admission.
type Admitted struct {
	DecisionID  string
	ExpiresAt   time.Time
	Environment string
	// Offline is true when the decision was served from the local record under the offline max-age policy.
	Offline bool
	// Bypassed is true for the explicit development bypass.
	Bypassed bool
	// TreeDigest is the signed decision artifact_digest when the decision is bound to the unpacked tree (it then names the archive as
	// package_digest). Empty when the decision is bound to the archive only. The installer recomputes the tree digest of what it extracted and
	// refuses anything else.
	TreeDigest string
	// EvidenceTreeDigest is subject.tree_digest of the signed evidence the decision rests on ("" when the evidence carries none or the decision
	// was served offline).
	EvidenceTreeDigest string
	// Decision is the verified Decision Contract v1 envelope (nil for the bypass). It is recorded outside the installed tree for `skpm exec`.
	Decision *Envelope
	// GateProduction is the signed v1.1 `production` member when skgate sent a v1.1 envelope (nil when it did not).
	GateProduction *bool
}

// Admitter admits one subject for installation. Implementations must fail closed.
type Admitter interface {
	Admit(ctx context.Context, s Subject) (*Admitted, error)
}

// Config configures the HTTP client.
type Config struct {
	BaseURL    string
	Token      string
	Keys       TrustedKeys
	Timeout    time.Duration
	HTTPClient *http.Client
	Now        func() time.Time
}

// Client talks to skgate.
type Client struct {
	base  *url.URL
	token string
	keys  TrustedKeys
	hc    *http.Client
	now   func() time.Time
}

const (
	defaultTimeout = 10 * time.Second
	maxTimeout     = 2 * time.Minute
	maxBody        = 1 << 20
)

// NewClient validates the configuration. Missing URL, token or trusted keys are errors.
func NewClient(cfg Config) (*Client, error) {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		return nil, errors.New("admission URL is not configured (SKPM_ADMISSION_URL)")
	}
	u, err := url.Parse(strings.TrimSpace(cfg.BaseURL))
	if err != nil || u.Host == "" {
		return nil, errors.New("admission URL is not a valid URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("admission URL must not contain credentials, a query or a fragment")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !isLoopback(u.Hostname()) {
			return nil, errors.New("admission URL must use https (plain http is only accepted for loopback hosts)")
		}
	default:
		return nil, errors.New("admission URL must use https")
	}
	// Migration: SKPM_ADMISSION_URL used to be the full evaluate endpoint.
	u.Path = strings.TrimSuffix(strings.TrimSuffix(u.Path, "/"), "/api/v1/evaluate")
	u.Path = strings.TrimSuffix(u.Path, "/")
	if strings.TrimSpace(cfg.Token) == "" {
		return nil, errors.New("admission bearer token is not configured (SKPM_ADMISSION_TOKEN_FILE or SKPM_ADMISSION_TOKEN)")
	}
	if len(cfg.Keys) == 0 {
		return nil, errors.New("no trusted skgate decision keys configured (SKPM_ADMISSION_TRUSTED_KEYS_FILE)")
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	if timeout > maxTimeout {
		timeout = maxTimeout
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: timeout}
	}
	hcCopy := *hc
	// Never follow redirects: the bearer token must only go to the configured host.
	hcCopy.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Client{base: u, token: strings.TrimSpace(cfg.Token), keys: cfg.Keys, hc: &hcCopy, now: now}, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (c *Client) endpoint(path string) string {
	u := *c.base
	if i := strings.IndexByte(path, '?'); i >= 0 {
		u.RawQuery = path[i+1:]
		path = path[:i]
	}
	u.Path = u.Path + path
	return u.String()
}

func (c *Client) do(ctx context.Context, method, path string, body []byte) ([]byte, int, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.endpoint(path), rd)
	if err != nil {
		return nil, 0, fmt.Errorf("admission request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		// Strip the URL error wrapper detail that could echo request internals; keep the cause class.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, 0, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("%w: reading response: %v", ErrUnavailable, err)
	}
	if len(data) > maxBody {
		return nil, resp.StatusCode, errors.New("admission response too large")
	}
	return data, resp.StatusCode, nil
}

func httpError(what string, status int, body []byte) error {
	msg := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, string(body))
	if len(msg) > 300 {
		msg = msg[:300]
	}
	return fmt.Errorf("%s: HTTP %d: %s", what, status, strings.TrimSpace(msg))
}

type wireSubject struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Digest  string `json:"digest"`
}

type wireEvidence struct {
	SubjectDigest    string          `json:"subject_digest"`
	SecurityEvidence json.RawMessage `json:"security_evidence"`
	// Provenance is the signed in-toto provenance (skgate evidence.dsse_envelope): the policy's signature and provenance requirement.
	Provenance json.RawMessage `json:"dsse_envelope,omitempty"`
	// VerifiedEvaluation is skeval's Verified Evaluation (skgate evidence.verified_evaluation): assurance.require_evaluation.
	VerifiedEvaluation json.RawMessage `json:"verified_evaluation,omitempty"`
}

type wireRequest struct {
	Subject     wireSubject  `json:"subject"`
	Environment string       `json:"environment"`
	Evidence    wireEvidence `json:"evidence"`
}

type wireReason struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// wireDecision is the UNSIGNED evaluate response. Only SignedDecision (and SignedDecisionV11, which is verified the same way) is trusted;
// every other member is cross-checked against the signed payload or used for messages. Unknown members are refused, so the known additive
// members of newer skgate versions are declared here explicitly (they carry no authority: skpm never decides on them).
type wireDecision struct {
	SchemaVersion  string          `json:"schema_version"`
	DecisionID     string          `json:"decision_id"`
	Decision       string          `json:"decision"`
	Subject        wireSubject     `json:"subject"`
	Environment    string          `json:"environment"`
	Tenant         string          `json:"tenant,omitempty"`
	PolicyName     string          `json:"policy_name"`
	PolicyDigest   string          `json:"policy_digest"`
	EvidenceDigest string          `json:"evidence_digest"`
	TreeDigest     string          `json:"tree_digest,omitempty"`
	EvaluatedAt    string          `json:"evaluated_at"`
	ExpiresAt      string          `json:"expires_at"`
	Issuer         string          `json:"issuer"`
	KeyID          string          `json:"key_id"`
	RequestedBy    string          `json:"requested_by"`
	EvidenceSource string          `json:"evidence_source"`
	SignedDecision *Envelope       `json:"signed_decision"`
	Reasons        []wireReason    `json:"reasons"`
	RuntimePolicy  json.RawMessage `json:"runtime_policy"`

	// Additive members (skgate main and later). Informational only.
	EvaluationCheck        string   `json:"evaluation_check,omitempty"`
	EvaluationRecordDigest string   `json:"evaluation_record_digest,omitempty"`
	ApprovalDigests        []string `json:"approval_digests,omitempty"`
	ApproverKeyIDs         []string `json:"approver_key_ids,omitempty"`
	EvidenceKeyID          string   `json:"evidence_key_id,omitempty"`
	// ArtifactKind repeats the signed artifact_kind ("hook"; absent for a skill). It is cross-checked against the signed payload.
	ArtifactKind string `json:"artifact_kind,omitempty"`
	// SignedDecisionV11 is the Decision Contract v1.1 envelope (same decision key, own payload type). When present it is verified as
	// strictly as the v1 envelope and must describe the same decision; a tampered or inconsistent v1.1 envelope refuses the admission.
	SignedDecisionV11 *Envelope `json:"signed_decision_v1_1,omitempty"`
}

func decodeStrict(data []byte, v any) error {
	if err := rejectDuplicateKeys(data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data after JSON document")
	}
	return nil
}

// Verified is a decision that passed every check.
type Verified struct {
	Payload  *SignedPayload
	Envelope Envelope
	// EvidenceTreeDigest is subject.tree_digest of the evidence that was forwarded ("" if none).
	EvidenceTreeDigest string
	// GateProduction is the verified v1.1 `production` member, nil when no v1.1 envelope was sent.
	GateProduction *bool
}

// Evaluate posts the subject and its signed evidence to skgate and returns the verified decision. evidence is the signed DSSE security
// evidence envelope exactly as delivered with the package; it is forwarded unchanged.
func (c *Client) Evaluate(ctx context.Context, s Subject, environment string, evidence json.RawMessage) (*Verified, error) {
	return c.EvaluateWith(ctx, s, environment, evidence, Supporting{})
}

// EvaluateWith is Evaluate with the supporting attestations of the same package (provenance, Verified Evaluation), forwarded unchanged.
func (c *Client) EvaluateWith(ctx context.Context, s Subject, environment string, evidence json.RawMessage, sup Supporting) (*Verified, error) {
	if environment == "" {
		return nil, errors.New("admission environment is empty")
	}
	if len(evidence) == 0 {
		return nil, ErrNoEvidence
	}
	body, err := json.Marshal(wireRequest{
		Subject:     wireSubject{Name: s.Name, Version: s.Version, Digest: s.FullDigest()},
		Environment: environment,
		Evidence:    wireEvidence{SubjectDigest: s.FullDigest(), SecurityEvidence: evidence, Provenance: sup.Provenance, VerifiedEvaluation: sup.VerifiedEvaluation},
	})
	if err != nil {
		return nil, fmt.Errorf("marshal admission request: %w", err)
	}
	data, status, err := c.do(ctx, http.MethodPost, "/api/v1/evaluate", body)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, httpError("admission evaluate", status, data)
	}
	var out wireDecision
	if err := decodeStrict(data, &out); err != nil {
		return nil, fmt.Errorf("admission decision is not valid: %w", err)
	}
	switch out.Decision {
	case DecisionAllow:
	case DecisionDeny, DecisionReviewRequired, DecisionReassessRequired:
		return nil, &RefusedError{Msg: fmt.Sprintf("admission refused %s: decision=%s%s", s, out.Decision, reasonText(out.Reasons))}
	default:
		return nil, fmt.Errorf("admission returned unknown decision %q", out.Decision)
	}
	if out.SignedDecision == nil {
		return nil, errors.New("admission ALLOW carries no signed decision (unsigned decisions are not accepted)")
	}
	p, err := VerifyDecision(*out.SignedDecision, c.keys, c.now())
	if err != nil {
		return nil, err
	}
	if err := p.Expect(s.FullDigest(), environment); err != nil {
		return nil, err
	}
	// The decision binds what skrun runs. When the signed evidence carries a tree digest, the decision must be bound to exactly that tree
	// (artifact_digest) and name the archive (package_digest); without one it is bound to the archive itself.
	if tree := evidenceTreeDigest(evidence); tree != "" {
		if err := treedigest.Validate(tree); err != nil {
			return nil, fmt.Errorf("signed evidence subject.tree_digest: %w", err)
		}
		if p.ArtifactDigest != tree || p.PackageDigest != s.FullDigest() {
			return nil, fmt.Errorf("decision binds %s (package %s) but the signed evidence maps %s to tree %s", p.ArtifactDigest, p.PackageDigest, s.FullDigest(), tree)
		}
		if out.TreeDigest != "" && out.TreeDigest != tree {
			return nil, errors.New("response tree_digest differs from the signed evidence")
		}
	} else if p.PackageDigest != "" {
		return nil, errors.New("decision names a package digest but the evidence carries no tree digest")
	}
	if out.DecisionID != p.DecisionID {
		return nil, errors.New("decision_id of the response differs from the signed decision_id")
	}
	if out.ArtifactKind != p.ArtifactKind {
		return nil, errors.New("artifact_kind of the response differs from the signed artifact_kind")
	}
	// skpm admits packages in order to install them as skills. A decision that admits the package as a hook authorizes no skill install.
	if p.Kind() != KindSkill {
		return nil, &RefusedError{Msg: fmt.Sprintf("admission refused %s: the gate admitted it as a %s, and skpm installs skills only (a hook is executed by an admitted hook runner, never installed as a skill)", s, p.Kind())}
	}
	if out.Subject.Digest != s.FullDigest() {
		return nil, errors.New("response subject digest differs from the requested digest")
	}
	v := &Verified{Payload: p, Envelope: *out.SignedDecision, EvidenceTreeDigest: evidenceTreeDigest(evidence)}
	if out.SignedDecisionV11 != nil {
		p11, err := VerifyDecisionV11(*out.SignedDecisionV11, c.keys, c.now(), p)
		if err != nil {
			return nil, fmt.Errorf("signed_decision_v1_1: %w", err)
		}
		if IsProduction(environment) && !p11.Production {
			return nil, fmt.Errorf("decision for environment %q was signed by a NON-production gate (v1.1 production=false)", environment)
		}
		prod := p11.Production
		v.GateProduction = &prod
	}
	return v, nil
}

// evidenceTreeDigest returns the signed subject.tree_digest of a DSSE evidence envelope ("" if none or unreadable; the signature is verified
// by the evidence provider before and by skgate after).
func evidenceTreeDigest(evidence json.RawMessage) string {
	var env Envelope
	if json.Unmarshal(evidence, &env) != nil {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return ""
	}
	var p struct {
		Subject struct {
			TreeDigest string `json:"tree_digest"`
		} `json:"subject"`
	}
	if json.Unmarshal(raw, &p) != nil {
		return ""
	}
	return p.Subject.TreeDigest
}

// decodeStrictLoose decodes the unsigned wrapper of a status answer: duplicate members and trailing data are refused, unknown unsigned members are
// ignored (they are not trusted anyway).
func decodeStrictLoose(data []byte, v any) error {
	if err := rejectDuplicateKeys(data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data after JSON document")
	}
	return nil
}

func reasonText(rs []wireReason) string {
	if len(rs) == 0 {
		return ""
	}
	parts := make([]string, 0, len(rs))
	for _, r := range rs {
		parts = append(parts, r.Code+": "+r.Message)
	}
	return " (" + strings.Join(parts, "; ") + ")"
}

// wireStatus is the unsigned envelope around the signed status. Only SignedStatus is trusted; the other members are for humans.
type wireStatus struct {
	DecisionID   string    `json:"decision_id"`
	Status       string    `json:"status"`
	Valid        bool      `json:"valid"`
	CheckedAt    string    `json:"checked_at"`
	SignedStatus *Envelope `json:"signed_status"`
}

// StatusPayload is the signed content of a status answer (skgate internal/contract.StatusPayload).
type StatusPayload struct {
	SchemaVersion  string `json:"schema_version"`
	DecisionID     string `json:"decision_id"`
	Status         string `json:"status"`
	Valid          bool   `json:"valid"`
	ArtifactDigest string `json:"artifact_digest,omitempty"`
	Environment    string `json:"environment,omitempty"`
	Nonce          string `json:"nonce"`
	IssuedAt       string `json:"issued_at"`
	ExpiresAt      string `json:"expires_at"`
	IssuedBy       string `json:"issued_by"`
	KeyID          string `json:"key_id"`
}

const (
	// StatusPayloadType and StatusSchemaVersion are skgate's signed status contract.
	StatusPayloadType   = "application/vnd.skgate.status.v1+json"
	StatusSchemaVersion = "skgate.status/v1"
	// statusFreshness is how old a status answer may be when received; statusSkew is the clock skew tolerated on top.
	statusFreshness = 30 * time.Second
	statusSkew      = 60 * time.Second
)

// CheckStatus re-checks a decision against skgate's revocation state. Anything but status "valid" bound to the same decision, digest and
// environment is a refusal; revoked and quarantined are reported as such.
func (c *Client) CheckStatus(ctx context.Context, p *SignedPayload) error {
	nb := make([]byte, 16)
	if _, err := rand.Read(nb); err != nil {
		return fmt.Errorf("status nonce: %w", err)
	}
	nonce := hex.EncodeToString(nb)
	data, status, err := c.do(ctx, http.MethodGet, "/api/v1/decisions/"+url.PathEscape(p.DecisionID)+"/status?nonce="+nonce, nil)
	if err != nil {
		return err
	}
	// skgate answers 200 also for non-valid statuses (and 404 "unknown"); only the signed answer decides.
	if status != http.StatusOK && status != http.StatusNotFound {
		return httpError("admission status", status, data)
	}
	var wire wireStatus
	if err := decodeStrictLoose(data, &wire); err != nil {
		return fmt.Errorf("admission status is not valid: %w", err)
	}
	if wire.SignedStatus == nil {
		return errors.New("admission status is not signed (unsigned status answers are not accepted)")
	}
	raw, err := verifyEnvelopeSig(*wire.SignedStatus, c.keys, StatusPayloadType)
	if err != nil {
		return fmt.Errorf("admission status: %w", err)
	}
	if err := rejectDuplicateKeys(raw); err != nil {
		return fmt.Errorf("admission status payload: %w", err)
	}
	var st StatusPayload
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return fmt.Errorf("admission status payload: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("admission status payload: trailing data")
	}
	if st.SchemaVersion != StatusSchemaVersion {
		return fmt.Errorf("status schema_version %q is not %q", st.SchemaVersion, StatusSchemaVersion)
	}
	if st.Nonce != nonce {
		return errors.New("status answer is bound to another nonce (replayed answer)")
	}
	issued, err1 := time.Parse(time.RFC3339, st.IssuedAt)
	exp, err2 := time.Parse(time.RFC3339, st.ExpiresAt)
	if err1 != nil || err2 != nil {
		return errors.New("status answer has no valid issued_at/expires_at")
	}
	now := c.now()
	if issued.After(now.Add(statusSkew)) || now.Sub(issued) > statusFreshness+statusSkew || !now.Before(exp.Add(statusSkew)) {
		return errors.New("status answer is outside its freshness window")
	}
	switch st.Status {
	case "valid":
	case "revoked", "quarantined":
		return &RefusedError{Msg: fmt.Sprintf("decision %s is %s", p.DecisionID, st.Status), Revoked: true}
	default:
		return fmt.Errorf("decision %s has status %q", p.DecisionID, st.Status)
	}
	if !st.Valid {
		return fmt.Errorf("decision %s is not valid", p.DecisionID)
	}
	if wire.DecisionID != p.DecisionID || st.DecisionID != p.DecisionID || st.ArtifactDigest != p.AdmissionDigest() || st.Environment != p.Environment {
		return errors.New("admission status does not match the decision (decision id, digest or environment differ)")
	}
	return nil
}

// ReadTokenFile reads a bearer token from a file. The value never appears in an error.
func ReadTokenFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("admission token file: %w", err)
	}
	tok := strings.TrimSpace(string(data))
	if tok == "" {
		return "", errors.New("admission token file is empty")
	}
	return tok, nil
}
