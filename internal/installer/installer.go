package installer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/domehahn/sklib/spec"
	"github.com/domehahn/skpm/v2/internal/admission"
	"github.com/domehahn/skpm/v2/internal/cache"
	"github.com/domehahn/skpm/v2/internal/httpclient"
	"github.com/domehahn/skpm/v2/internal/lockfile"
	"github.com/domehahn/skpm/v2/internal/registry"
	"github.com/domehahn/skpm/v2/internal/skill"
	"github.com/domehahn/skpm/v2/internal/treedigest"
	"golang.org/x/sync/errgroup"
)

// sharedHTTPClient is used for lockfile-URL downloads (httpRegistry) — see
// internal/httpclient's package doc for why this isn't http.DefaultClient.
var sharedHTTPClient = httpclient.New()

type Options struct {
	DryRun         bool
	Concurrency    int
	WorkDir        string
	admitted       map[string]*admission.Admitted
	LockfileDigest string
	// Limits bound archive reading (skillspec tree-digest §6). Zero means treedigest.DefaultLimits.
	Limits treedigest.Limits
	// Admission decides, per locked skill, whether it may be materialized. It is mandatory: Install refuses to run without it, and all
	// skills are admitted before the first byte is extracted. Use admission.NewDevBypass for the explicit (non-production) bypass.
	Admission admission.Admitter
}

type Result struct {
	Installed []string
	FromCache []string
	Skipped   []string
	// TreeDigests maps each installed skill to its tree digest, for skills whose digest is bound to a verified source (the signed decision,
	// the signed evidence or the lockfile pin) and equals what was installed. Only these may be written to the lockfile (lockfile.md rule 5).
	TreeDigests map[string]string
	mu          sync.Mutex
}

func (r *Result) addTreeDigest(name, d string) {
	r.mu.Lock()
	if r.TreeDigests == nil {
		r.TreeDigests = map[string]string{}
	}
	r.TreeDigests[name] = d
	r.mu.Unlock()
}

func (r *Result) addInstalled(name string) {
	r.mu.Lock()
	r.Installed = append(r.Installed, name)
	r.mu.Unlock()
}

func (r *Result) addFromCache(name string) {
	r.mu.Lock()
	r.FromCache = append(r.FromCache, name)
	r.mu.Unlock()
}

func (r *Result) addSkipped(name string) {
	r.mu.Lock()
	r.Skipped = append(r.Skipped, name)
	r.mu.Unlock()
}

type Installer struct {
	cache *cache.Cache
	// clients: the HTTP client per lockfile source (registry name) for lockfile-URL downloads, e.g. a registry that requires an mTLS
	// client identity (registry.ClientFor). A source without one uses the default client.
	clients map[string]*http.Client
}

// WithSourceClient makes downloads of skills locked from source use client.
func (ins *Installer) WithSourceClient(source string, client *http.Client) *Installer {
	if ins.clients == nil {
		ins.clients = map[string]*http.Client{}
	}
	ins.clients[source] = client
	return ins
}

func New(c *cache.Cache) *Installer {
	return &Installer{cache: c}
}

// Install reads a lockfile and installs all skills into the working directory.
// afterExtract is a test seam: it runs on every installed directory after the swap and before the final verification.
var afterExtract func(dir string)

// Install reads a lockfile and installs all skills into the working directory.
//
// Every skill is admitted first. Then, per skill, the cached archive is re-hashed against the lockfile pin, read and validated as a tree
// (skillspec tree-digest §4/§5: no links or other non-regular members, safe paths, no collisions, the packaging root stripped exactly per
// §4.6), and its tree digest must equal every verified expectation: the signed decision artifact_digest, the signed evidence
// subject.tree_digest and the lockfile tree_digest. The tree is written to a staging directory, swapped into place, and the tree digest of the
// INSTALLED directory is recomputed (§5.3). Any mismatch or error rolls back every directory this call replaced, restoring what was there.
// The install marker is written outside the installed tree (MarkerPath) only after everything verified.
func (ins *Installer) Install(ctx context.Context, lf *lockfile.LockFile, opts Options) (*Result, error) {
	if opts.WorkDir == "" {
		opts.WorkDir = "."
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 4
	}
	if opts.Limits == (treedigest.Limits{}) {
		opts.Limits = treedigest.DefaultLimits()
	}

	if opts.Admission == nil {
		return nil, fmt.Errorf("install refused: no admission gate configured (admission is mandatory)")
	}
	if err := ValidatePins(lf); err != nil {
		return nil, err
	}
	admitted := make(map[string]*admission.Admitted, len(lf.Skills))
	for _, sl := range lf.Skills {
		adm, err := opts.Admission.Admit(ctx, SubjectOf(sl))
		if err != nil {
			var refused *admission.RefusedError
			if errors.As(err, &refused) && refused.Revoked {
				ins.cache.Remove(sl.SHA256) // never serve a revoked artifact from the cache again
			}
			return nil, fmt.Errorf("admission failed, nothing was installed: %w", err)
		}
		if adm == nil {
			return nil, fmt.Errorf("admission failed for %s@%s: gate returned no decision", sl.Name, sl.Version)
		}
		if err := admission.CheckPrerelease(sl.Version, adm); err != nil {
			return nil, fmt.Errorf("admission failed, nothing was installed: %s: %w", sl.Name, err)
		}
		admitted[sl.Name] = adm
	}
	opts.admitted = admitted

	result := &Result{}
	var (
		swapsMu sync.Mutex
		swaps   []swap
		markers []MaterializedIdentity
	)
	g, gctx := errgroup.WithContext(ctx)
	sem := make(chan struct{}, opts.Concurrency)

	for _, sl := range lf.Skills {
		sl := sl
		g.Go(func() error {
			sem <- struct{}{}
			defer func() { <-sem }()
			done, marker, err := ins.installOne(gctx, sl, opts, result)
			swapsMu.Lock()
			swaps = append(swaps, done...)
			if marker != nil {
				markers = append(markers, *marker)
			}
			swapsMu.Unlock()
			return err
		})
	}

	if err := g.Wait(); err != nil {
		if rerr := rollback(swaps); rerr != nil {
			return result, fmt.Errorf("%w (rollback incomplete: %v)", err, rerr)
		}
		result.Installed, result.FromCache, result.TreeDigests = nil, nil, nil
		return result, fmt.Errorf("%w (install rolled back)", err)
	}
	for _, m := range markers {
		if err := writeMarker(opts.WorkDir, m); err != nil {
			_ = rollback(swaps)
			return result, fmt.Errorf("write install marker for %s: %w (install rolled back)", m.Name, err)
		}
	}
	commit(swaps)
	return result, nil
}

// ErrIntegrity marks an install refused by verification (archive pin, tree validation, tree digest binding), as opposed to an infrastructure
// failure. The CLI reports it with its cause (exit 5); it must never be shown as an opaque internal error.
var ErrIntegrity = errors.New("integrity verification failed")

type integrityError struct{ err error }

func (e integrityError) Error() string   { return e.err.Error() }
func (e integrityError) Unwrap() []error { return []error{e.err, ErrIntegrity} }
func integrity(err error) error          { return integrityError{err} }

// swap records one directory this install replaced: dest now holds the new tree, backup (if any) the previous content.
type swap struct {
	dest   string
	backup string
}

func rollback(swaps []swap) error {
	var errs []string
	for i := len(swaps) - 1; i >= 0; i-- {
		s := swaps[i]
		if err := os.RemoveAll(s.dest); err != nil {
			errs = append(errs, err.Error())
			continue
		}
		if s.backup != "" {
			if err := os.Rename(s.backup, s.dest); err != nil {
				errs = append(errs, err.Error())
			}
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func commit(swaps []swap) {
	for _, s := range swaps {
		if s.backup != "" {
			_ = os.RemoveAll(s.backup)
		}
	}
}

// ArchiveForm is the declared archive form of a locked skill: package_type, else the suffix of artifact, else of download_url. The content is
// never sniffed (tree-digest §5), except for a legacy lockfile entry that declares nothing at all.
func ArchiveForm(sl lockfile.SkillLock, data []byte) (treedigest.Form, error) {
	switch strings.ToLower(strings.TrimSpace(sl.PackageType)) {
	case "tgz", "tar.gz":
		return treedigest.FormTGZ, nil
	case "zip":
		return treedigest.FormZip, nil
	case "":
	default:
		return "", &treedigest.RefusedError{Code: treedigest.CodeUnsupportedFormat, Detail: "package_type " + sl.PackageType}
	}
	for _, n := range []string{sl.Artifact, sl.DownloadURL} {
		n = strings.SplitN(strings.SplitN(n, "?", 2)[0], "#", 2)[0]
		if f, err := treedigest.FormFromName(n); err == nil {
			return f, nil
		}
	}
	// Legacy entry without any declared format.
	if len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b {
		return treedigest.FormTGZ, nil
	}
	return treedigest.FormZip, nil
}

// expectedTreeDigests are the verified values the installed tree must equal, keyed by where they come from.
func expectedTreeDigests(sl lockfile.SkillLock, adm *admission.Admitted) (map[string]string, error) {
	exp := map[string]string{}
	for src, d := range map[string]string{"lockfile tree_digest": sl.TreeDigest, "admitted decision artifact_digest": adm.TreeDigest, "signed evidence subject.tree_digest": adm.EvidenceTreeDigest} {
		if d == "" {
			continue
		}
		if err := treedigest.Validate(d); err != nil {
			return nil, fmt.Errorf("%s: %w", src, err)
		}
		exp[src] = d
	}
	return exp, nil
}

func compareTree(name, where, got string, exp map[string]string) error {
	for src, d := range exp {
		if d != got {
			return integrity(fmt.Errorf("skill %s: tree digest mismatch: %s is %s, the %s is %s", name, where, got, src, d))
		}
	}
	return nil
}

func (ins *Installer) installOne(ctx context.Context, sl lockfile.SkillLock, opts Options, result *Result) ([]swap, *MaterializedIdentity, error) {
	if opts.DryRun {
		result.addSkipped(sl.Name)
		return nil, nil, nil
	}
	adm := opts.admitted[sl.Name]
	if adm == nil {
		return nil, nil, fmt.Errorf("skill %s: not admitted", sl.Name)
	}

	pkgPath, fromCache, err := ins.ensureCached(ctx, sl)
	if err != nil {
		return nil, nil, fmt.Errorf("skill %s: %w", sl.Name, err)
	}
	data, err := readLimited(pkgPath, opts.Limits.MaxArchiveBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("skill %s: %w", sl.Name, err)
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != sl.SHA256 {
		return nil, nil, integrity(fmt.Errorf("skill %s: SHA256 mismatch: expected %s, got %s", sl.Name, sl.SHA256, got))
	}
	form, err := ArchiveForm(sl, data)
	if err != nil {
		return nil, nil, fmt.Errorf("skill %s: %w", sl.Name, err)
	}
	tree, err := treedigest.ReadArchive(form, data, opts.Limits)
	if err != nil {
		return nil, nil, integrity(fmt.Errorf("skill %s: package refused: %w", sl.Name, err))
	}
	// skpm installs skills. A hook package is never materialized into a skill directory, whatever admitted it; a package whose kind cannot be
	// read unambiguously is refused the same way. Checked before anything is written.
	if err := refuseNonSkill(sl.Name, tree); err != nil {
		return nil, nil, err
	}
	exp, err := expectedTreeDigests(sl, adm)
	if err != nil {
		return nil, nil, fmt.Errorf("skill %s: %w", sl.Name, err)
	}
	if len(exp) == 0 && admission.IsProduction(adm.Environment) {
		return nil, nil, integrity(fmt.Errorf("skill %s: no verified tree digest (neither the decision, the evidence nor the lockfile binds one); refused in production", sl.Name))
	}
	// Refuse before anything is written when the archive is not what was admitted.
	if err := compareTree(sl.Name, "the package tree", tree.Digest, exp); err != nil {
		return nil, nil, err
	}

	var done []swap
	for _, dest := range sl.InstalledTo {
		absTarget, err := safeInstallPath(opts.WorkDir, dest)
		if err != nil {
			return done, nil, fmt.Errorf("skill %s: %w", sl.Name, err)
		}
		sw, err := placeTree(tree, absTarget, opts.Limits)
		if sw != nil {
			done = append(done, *sw)
		}
		if err != nil {
			return done, nil, fmt.Errorf("skill %s: install to %s: %w", sl.Name, dest, err)
		}
		if afterExtract != nil {
			afterExtract(absTarget)
		}
		got, err := treedigest.DigestDirectory(absTarget, opts.Limits)
		if err != nil {
			return done, nil, integrity(fmt.Errorf("skill %s: installed tree %s refused: %w", sl.Name, dest, err))
		}
		if got != tree.Digest {
			return done, nil, integrity(fmt.Errorf("skill %s: tree digest mismatch: installed %s is %s, the package tree is %s", sl.Name, dest, got, tree.Digest))
		}
		if err := compareTree(sl.Name, "installed "+dest, got, exp); err != nil {
			return done, nil, err
		}
	}

	if len(exp) > 0 {
		result.addTreeDigest(sl.Name, tree.Digest)
	}
	marker := ins.identity(sl, opts, adm, tree.Digest, form)
	if fromCache {
		result.addFromCache(sl.Name)
	} else {
		result.addInstalled(sl.Name)
	}
	return done, &marker, nil
}

// ErrNotASkill marks a package that is refused because it is not (unambiguously) a skill.
var ErrNotASkill = errors.New("package is not a skill")

// refuseNonSkill reads the artifact kind from every contract file of the validated tree (skillspec docs/artifact-kinds.md).
func refuseNonSkill(name string, tree *treedigest.Tree) error {
	manifests := map[string][]byte{}
	for _, f := range tree.Files {
		if skill.IsManifestName(f.Path) {
			manifests[f.Path] = f.Data
		}
	}
	kind, err := skill.PackageKind(manifests)
	if err != nil {
		return fmt.Errorf("skill %s: %w: %w", name, ErrNotASkill, err)
	}
	if kind != skill.KindSkill {
		return fmt.Errorf("skill %s: %w: it declares kind %s; a %s is executed by an admitted hook runner and is never installed as a skill", name, ErrNotASkill, kind, kind)
	}
	return nil
}

func readLimited(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, &treedigest.RefusedError{Code: treedigest.CodeLimitExceeded, Detail: "archive size"}
	}
	return data, nil
}

// safeInstallPath joins a lockfile installed_to entry to the work dir and refuses anything that leaves it.
func safeInstallPath(workDir, dest string) (string, error) {
	if dest == "" || filepath.IsAbs(dest) || strings.Contains(filepath.ToSlash(dest), "..") {
		return "", fmt.Errorf("installed_to %q is not a relative path inside the project", dest)
	}
	abs := filepath.Join(workDir, filepath.FromSlash(dest))
	rel, err := filepath.Rel(workDir, abs)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return "", fmt.Errorf("installed_to %q is not a relative path inside the project", dest)
	}
	return abs, nil
}

// placeTree writes the validated tree into a staging directory next to dest, verifies the staged directory, and swaps it into place. It
// returns the swap (for rollback) as soon as dest has been replaced.
func placeTree(tree *treedigest.Tree, dest string, lim treedigest.Limits) (*swap, error) {
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return nil, fmt.Errorf("create parent directory: %w", err)
	}
	staging, err := os.MkdirTemp(filepath.Dir(dest), "."+filepath.Base(dest)+"~skpm-staging-")
	if err != nil {
		return nil, fmt.Errorf("create staging directory: %w", err)
	}
	if err := os.Chmod(staging, 0o755); err != nil {
		os.RemoveAll(staging)
		return nil, err
	}
	if err := writeTree(tree, staging); err != nil {
		os.RemoveAll(staging)
		return nil, fmt.Errorf("extract to staging: %w", err)
	}
	if got, err := treedigest.DigestDirectory(staging, lim); err != nil || got != tree.Digest {
		os.RemoveAll(staging)
		if err == nil {
			err = fmt.Errorf("staged tree digest %s differs from the package tree %s", got, tree.Digest)
		}
		return nil, err
	}
	sw := &swap{dest: dest}
	if _, err := os.Lstat(dest); err == nil {
		backup := staging + "-backup"
		if err := os.Rename(dest, backup); err != nil {
			os.RemoveAll(staging)
			return nil, fmt.Errorf("back up existing directory: %w", err)
		}
		sw.backup = backup
	}
	if err := os.Rename(staging, dest); err != nil {
		os.RemoveAll(staging)
		if sw.backup != "" {
			_ = os.Rename(sw.backup, dest)
		}
		return nil, fmt.Errorf("rename staging to destination: %w", err)
	}
	return sw, nil
}

// writeTree materializes the tree's regular files under root. Paths were validated by treedigest (relative, no '..', no links); files are
// created exclusively and never through a symlink.
func writeTree(tree *treedigest.Tree, root string) error {
	for _, f := range tree.Files {
		p := filepath.Join(root, filepath.FromSlash(f.Path))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		out, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY|oNoFollow, 0o644)
		if err != nil {
			return err
		}
		_, werr := io.Copy(out, bytes.NewReader(f.Data))
		if cerr := out.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			return werr
		}
	}
	return nil
}

func (ins *Installer) identity(sl lockfile.SkillLock, opts Options, adm *admission.Admitted, tree string, form treedigest.Form) MaterializedIdentity {
	pkgDigest := "sha256:" + sl.SHA256
	pkgRef := fmt.Sprintf("%s@%s", sl.Name, sl.Version)
	if sl.Namespace != "" && sl.Namespace != "default" {
		pkgRef = fmt.Sprintf("%s/%s@%s", sl.Namespace, sl.Name, sl.Version)
	}
	var paths []string
	for _, d := range sl.InstalledTo {
		paths = append(paths, filepath.Join(opts.WorkDir, filepath.FromSlash(d)))
	}
	first := ""
	if len(paths) > 0 {
		first = paths[0]
	}
	return MaterializedIdentity{
		SchemaVersion:       MarkerSchemaVersion,
		Package:             pkgRef,
		PackageDigest:       pkgDigest,
		PackageType:         string(form),
		CompiledDigest:      tree,
		TreeDigest:          tree,
		Registry:            sl.Source,
		InstalledPath:       first,
		InstalledPaths:      paths,
		LockfileDigest:      opts.LockfileDigest,
		AdmissionDecisionID: adm.DecisionID,
		Environment:         adm.Environment,
		Decision:            adm.Decision,
		Bypassed:            adm.Bypassed,
		Name:                sl.Name,
		Version:             sl.Version,
		ArtifactDigest:      tree,
		MaterializedPath:    first,
		Verified:            true,
	}
}

func (ins *Installer) ensureCached(ctx context.Context, sl lockfile.SkillLock) (string, bool, error) {
	if sl.SHA256 != "" && ins.cache.Has(sl.SHA256) {
		return ins.cache.Path(sl.SHA256), true, nil
	}

	reg := buildRegistryFromLock(sl, ins.clients[sl.Source])
	artifact := &registry.ResolvedArtifact{
		Name:        sl.Name,
		Version:     sl.Version,
		DownloadURL: sl.DownloadURL,
		SHA256:      sl.SHA256,
	}

	tmpKey := sl.SHA256
	if tmpKey == "" {
		tmpKey = "dl-" + sl.Name
	}
	tmp := ins.cache.Path(tmpKey) + ".part"
	if err := os.MkdirAll(filepath.Dir(tmp), 0o755); err != nil {
		return "", false, fmt.Errorf("create cache dir: %w", err)
	}

	f, err := os.Create(tmp)
	if err != nil {
		return "", false, fmt.Errorf("create download tmp: %w", err)
	}

	h := sha256.New()
	mw := io.MultiWriter(f, h)

	if err := reg.Download(ctx, artifact, mw); err != nil {
		f.Close()
		os.Remove(tmp)
		return "", false, fmt.Errorf("download: %w", err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return "", false, err
	}

	actualSHA := hex.EncodeToString(h.Sum(nil))
	if sl.SHA256 != "" && actualSHA != sl.SHA256 {
		os.Remove(tmp)
		return "", false, fmt.Errorf("SHA256 mismatch: expected %s, got %s", sl.SHA256, actualSHA)
	}

	finalPath := ins.cache.Path(actualSHA)
	if err := os.Rename(tmp, finalPath); err != nil {
		os.Remove(tmp)
		return "", false, fmt.Errorf("cache rename: %w", err)
	}
	return finalPath, false, nil
}

func buildRegistryFromLock(sl lockfile.SkillLock, client *http.Client) registry.Registry {
	if sl.Source == "local" {
		return registry.NewLocalRegistry(filepath.Dir(sl.DownloadURL))
	}
	if client == nil {
		client = sharedHTTPClient
	}
	return &httpRegistry{client: client}
}

// httpRegistry downloads directly from an artifact's DownloadURL via HTTP(S).
type httpRegistry struct{ client *http.Client }

func (u *httpRegistry) Type() string { return "http" }

func (u *httpRegistry) Name() string { return "lockfile-url" }

func (u *httpRegistry) Capabilities(context.Context) (*registry.RegistryCapabilities, error) {
	return &registry.RegistryCapabilities{Download: true}, nil
}

func (u *httpRegistry) Resolve(_ context.Context, _ registry.ResolveRequest) (*registry.ResolvedArtifact, error) {
	return nil, fmt.Errorf("httpRegistry.Resolve not supported — URL is taken from lockfile")
}

func (u *httpRegistry) Download(ctx context.Context, artifact *registry.ResolvedArtifact, dest io.Writer) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, artifact.DownloadURL, nil)
	if err != nil {
		return err
	}
	resp, err := u.client.Do(req)
	if err != nil {
		return fmt.Errorf("download %s: %w", artifact.DownloadURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s: HTTP %d", artifact.DownloadURL, resp.StatusCode)
	}
	_, err = httpclient.CopyLimited(dest, resp.Body)
	return err
}

// SubjectOf is the admission subject for a locked skill.
func SubjectOf(sl lockfile.SkillLock) admission.Subject {
	return admission.Subject{Namespace: sl.Namespace, Name: sl.Name, Version: sl.Version, Source: sl.Source, Digest: sl.SHA256}
}

// ValidatePins refuses a lockfile with a skill that carries no valid lowercase hex sha256 pin.
func ValidatePins(lf *lockfile.LockFile) error {
	for _, sl := range lf.Skills {
		if err := spec.ValidateSHA256(sl.SHA256); err != nil {
			return fmt.Errorf("lockfile entry %s@%s has no usable digest pin: %v", sl.Name, sl.Version, err)
		}
	}
	return nil
}
