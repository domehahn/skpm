package registry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// ErrTransport marks a failure to reach the registry (connection, timeout, truncated body). Only these failures may fall under the offline
// policy of the admission gate; an HTTP answer, however negative, is definitive.
var ErrTransport = errors.New("registry unreachable")

// maxEvidenceBytes bounds an evidence envelope (SkillForge accepts at most 512 KiB).
const maxEvidenceBytes = 1 << 20

// VerifiedResolution is the answer of a registry that resolves by the "verified-evidence" policy: the version it picked, the package digest it
// is bound to and the evidence reference the version was chosen on.
type VerifiedResolution struct {
	Namespace      string `json:"namespace"`
	Name           string `json:"name"`
	Version        string `json:"version"`
	SHA256         string `json:"sha256"`
	EvidenceDigest string `json:"evidence_digest"`
	EvidenceURL    string `json:"evidence_url"`
	Policy         string `json:"policy"`
	Signature      string `json:"signature_status"`
	Scan           string `json:"scan_status"`
}

// EvidenceRegistry is the optional capability of a registry that serves signed evidence by digest (SkillForge evidence contract):
// policy resolution plus digest-bound retrieval. Implementations must not interpret the evidence; trust is established by the caller.
type EvidenceRegistry interface {
	// ResolveVerified resolves an exact version (or a constraint) by policy. A version that is not eligible is an error, never another version.
	ResolveVerified(ctx context.Context, ref SkillRef, constraint string) (*VerifiedResolution, error)
	// FetchEvidence returns the stored envelope bytes for the digest, exactly as the registry holds them.
	FetchEvidence(ctx context.Context, ref SkillVersionRef, digest string) ([]byte, error)
}

// ErrNotEligible marks a registry refusal to resolve a version because the registry's trust policy does not admit it (SkillForge
// 409 VERSION_NOT_ELIGIBLE: no verified signature, no passed and unexpired scan evidence, or no accepted evidence reference). The registry
// never substitutes another version; the refusal is final.
var ErrNotEligible = errors.New("version is not eligible under the registry's verified-evidence policy")

// ErrWithdrawn marks a version the registry withdrew (SkillForge 410 VERSION_WITHDRAWN: yanked, signer revoked, scan failed or rejected).
var ErrWithdrawn = errors.New("version was withdrawn by the registry")

// resolveStatusError turns a non-200 resolve answer into an error that keeps the registry's reason and, for trust refusals, wraps
// ErrNotEligible or ErrWithdrawn so callers can report them as verification failures rather than as user errors.
func resolveStatusError(name string, resp *http.Response) error {
	body := readErrorBody(resp)
	switch {
	case resp.StatusCode == http.StatusConflict && strings.Contains(body, "VERSION_NOT_ELIGIBLE"):
		return fmt.Errorf("%s resolve: HTTP %d: %s: %w", name, resp.StatusCode, body, ErrNotEligible)
	case resp.StatusCode == http.StatusGone && strings.Contains(body, "VERSION_WITHDRAWN"):
		return fmt.Errorf("%s resolve: HTTP %d: %s: %w", name, resp.StatusCode, body, ErrWithdrawn)
	}
	return fmt.Errorf("%s resolve: HTTP %d: %s", name, resp.StatusCode, body)
}

func (r *GenericHTTPRegistry) transportError(op string, err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return fmt.Errorf("%w: %s %s: %v", ErrTransport, r.name, op, err)
}

// ResolveVerified implements EvidenceRegistry on top of the registry's resolve endpoint.
func (r *GenericHTTPRegistry) ResolveVerified(ctx context.Context, ref SkillRef, constraint string) (*VerifiedResolution, error) {
	endpoint := r.endpoints["resolve"]
	if endpoint == "" || r.endpoints["evidence"] == "" {
		return nil, Unsupported(r.name, "verified-evidence resolution", "configure endpoints.resolve and endpoints.evidence")
	}
	httpReq, err := r.newRequest(ctx, http.MethodGet, r.endpointURL(endpoint, r.values(ref, constraint, "")), nil)
	if err != nil {
		return nil, err
	}
	resp, err := r.client.Do(httpReq)
	if err != nil {
		return nil, r.transportError("resolve", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, resolveStatusError(r.name, resp)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxEvidenceBytes))
	if err != nil {
		return nil, r.transportError("resolve", err)
	}
	var out VerifiedResolution
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("%s resolve decode: %w", r.name, err)
	}
	if out.Policy != "verified-evidence" || out.EvidenceDigest == "" || out.SHA256 == "" {
		return nil, fmt.Errorf("%s resolve: the registry did not apply the verified-evidence policy (no evidence reference in the answer)", r.name)
	}
	return &out, nil
}

// FetchEvidence implements EvidenceRegistry. The request carries the registry credentials (the consumer token); nothing follows redirects
// to another host because httpclient.New never forwards credentials across hosts.
func (r *GenericHTTPRegistry) FetchEvidence(ctx context.Context, ref SkillVersionRef, digest string) ([]byte, error) {
	endpoint := r.endpoints["evidence"]
	if endpoint == "" {
		return nil, Unsupported(r.name, "evidence retrieval", "configure endpoints.evidence")
	}
	if !strings.HasPrefix(digest, "sha256:") || len(digest) != len("sha256:")+64 {
		return nil, fmt.Errorf("%s evidence: malformed digest %q", r.name, digest)
	}
	values := r.values(SkillRef{Namespace: ref.Namespace, Name: ref.Name}, ref.Version, "")
	values["digest"] = digest
	// The digest contains a colon that must stay literal in the path.
	target := r.endpointURL(strings.ReplaceAll(endpoint, "{digest}", "DIGEST_PLACEHOLDER"), values)
	target = strings.ReplaceAll(target, "DIGEST_PLACEHOLDER", digest)
	httpReq, err := r.newRequest(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Accept", "application/vnd.dsse.envelope.v1+json")
	resp, err := r.client.Do(httpReq)
	if err != nil {
		return nil, r.transportError("evidence", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s evidence: HTTP %d: %s", r.name, resp.StatusCode, readErrorBody(resp))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxEvidenceBytes+1))
	if err != nil {
		return nil, r.transportError("evidence", err)
	}
	if len(body) > maxEvidenceBytes {
		return nil, fmt.Errorf("%s evidence: response too large", r.name)
	}
	return body, nil
}

// EvidenceIndexRegistry is the optional capability of a registry that lists a version's current evidence references by kind
// (skillspec registry API listVersionEvidence: {"current": {"scan": {"digest": ...}, "provenance": {"digest": ...}}}).
type EvidenceIndexRegistry interface {
	// ListEvidence returns kind -> digest ("sha256:<hex>") of the current references.
	ListEvidence(ctx context.Context, ref SkillVersionRef) (map[string]string, error)
}

// ListEvidence implements EvidenceIndexRegistry. Every HTTP answer other than 200 is an error (final); a missing endpoint is Unsupported.
func (r *GenericHTTPRegistry) ListEvidence(ctx context.Context, ref SkillVersionRef) (map[string]string, error) {
	endpoint := r.endpoints["evidence_index"]
	if endpoint == "" {
		return nil, Unsupported(r.name, "evidence index", "configure endpoints.evidence_index")
	}
	httpReq, err := r.newRequest(ctx, http.MethodGet, r.endpointURL(endpoint, r.values(SkillRef{Namespace: ref.Namespace, Name: ref.Name}, ref.Version, "")), nil)
	if err != nil {
		return nil, err
	}
	resp, err := r.client.Do(httpReq)
	if err != nil {
		return nil, r.transportError("evidence index", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s evidence index: HTTP %d: %s", r.name, resp.StatusCode, readErrorBody(resp))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxEvidenceBytes))
	if err != nil {
		return nil, r.transportError("evidence index", err)
	}
	var out struct {
		Current map[string]struct {
			Digest string `json:"digest"`
		} `json:"current"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("%s evidence index decode: %w", r.name, err)
	}
	refs := make(map[string]string, len(out.Current))
	for kind, ref := range out.Current {
		if !strings.HasPrefix(ref.Digest, "sha256:") || len(ref.Digest) != len("sha256:")+64 {
			return nil, fmt.Errorf("%s evidence index: malformed digest for %q", r.name, kind)
		}
		refs[kind] = ref.Digest
	}
	return refs, nil
}
