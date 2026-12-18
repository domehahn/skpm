package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/domehahn/skpm/v2/internal/admission"
	"github.com/domehahn/skpm/v2/internal/cache"
	"github.com/domehahn/skpm/v2/internal/config"
	"github.com/domehahn/skpm/v2/internal/installer"
	"github.com/domehahn/skpm/v2/internal/lockfile"
	"github.com/domehahn/skpm/v2/internal/treedigest"
	"github.com/spf13/cobra"
)

// EnvSkrun names the skrun binary for `skpm exec` (default: "skrun" from PATH).
const EnvSkrun = "SKPM_SKRUN"

// execPlan is what `skpm exec` hands to skrun.
type execPlan struct {
	Skrun string
	Args  []string
}

func newExecCmd() *cobra.Command {
	var (
		lockPath      string
		authorization string
		runID         string
		skgateURL     string
		skgateKeyFile string
		tokenFile     string
		receipt       string
		workspace     string
		skrunPath     string
	)
	cmd := &cobra.Command{
		Use:   "exec <skill> [flags] -- <command> [args...]",
		Short: "Run an installed, admitted skill through skrun (production hand-off)",
		Long: `Hands an installed skill to skrun for execution:

  skrun exec --production --package <archive> --artifact-dir <installed tree> \
             --authorization <file> --run-id <id> --skgate-url <url> --skgate-key-file <file> \
             --environment <decision environment> -- <command> [args...]

skpm does not execute anything itself. Before the hand-off it checks, and refuses on any failure:
  - the lockfile entry carries a tree_digest (lockfile version 2);
  - the install marker (outside the tree, .skpm/installed/<skill>.json) records that tree digest and the
    skgate decision the install was admitted with (a --dev-skip-admission install is refused);
  - the recorded decision verifies against the trusted skgate keys (SKPM_ADMISSION_TRUSTED_KEYS_FILE), is
    unexpired, is bound to the pinned package and binds exactly that tree digest;
  - the installed directory's tree digest (skillspec tree-digest §5.3) equals it;
  - the cached package archive hashes to the lockfile sha256 pin.

skrun then verifies all of this again on its own, consumes the execution authorization (issued by skgate for
the decision; skpm does not hold the authorizer role) and enforces the runtime policy.`,
		Args: cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			dash := cmd.ArgsLenAtDash()
			if dash != 1 || len(args) < 2 {
				return &UserError{Message: "usage: skpm exec <skill> [flags] -- <command> [args...]"}
			}
			name, command := args[0], args[1:]
			if authorization == "" || runID == "" {
				return &UserError{Message: "--authorization and --run-id are required: skrun runs only against a skgate execution authorization"}
			}
			if skgateURL == "" {
				skgateURL = os.Getenv(admission.EnvURL)
			}
			if skgateKeyFile == "" {
				skgateKeyFile = os.Getenv(admission.EnvTrustedKeys)
			}
			if skgateURL == "" || skgateKeyFile == "" {
				return &UserError{Message: fmt.Sprintf("--skgate-url and --skgate-key-file (or %s / %s) are required", admission.EnvURL, admission.EnvTrustedKeys)}
			}
			if skrunPath == "" {
				skrunPath = os.Getenv(EnvSkrun)
			}
			if skrunPath == "" {
				skrunPath = "skrun"
			}
			cfg, err := config.Load()
			if err != nil {
				return &InternalError{Message: "load config", Cause: err}
			}
			wd, err := os.Getwd()
			if err != nil {
				return &InternalError{Message: "working directory", Cause: err}
			}
			if lockPath == "" {
				lockPath = lockfile.DefaultFilename
			}
			pkgDir, err := os.MkdirTemp("", "skpm-exec-")
			if err != nil {
				return &InternalError{Message: "temp dir", Cause: err}
			}
			defer os.RemoveAll(pkgDir)
			plan, err := planExec(execInputs{
				WorkDir: wd, LockPath: lockPath, Name: name, Cache: cache.New(cfg.CacheDir), PackageDir: pkgDir, Now: time.Now(),
				Authorization: authorization, RunID: runID, SkgateURL: skgateURL, SkgateKeyFile: skgateKeyFile, TokenFile: tokenFile,
				Receipt: receipt, Workspace: workspace, Skrun: skrunPath, Command: command,
			})
			if err != nil {
				var ue *UserError
				if errors.As(err, &ue) {
					return err
				}
				return &AdmissionError{Message: err.Error()}
			}
			if globalDryRun {
				fmt.Fprintf(cmd.OutOrStdout(), "Dry run: would run\n  %s %s\n", plan.Skrun, strings.Join(plan.Args, " "))
				return nil
			}
			c := exec.CommandContext(cmd.Context(), plan.Skrun, plan.Args...) //nolint:gosec // argv, no shell
			c.Stdin = cmd.InOrStdin()
			c.Stdout = cmd.OutOrStdout()
			c.Stderr = cmd.ErrOrStderr()
			if err := c.Run(); err != nil {
				var exit *exec.ExitError
				if errors.As(err, &exit) {
					return &UserError{Message: fmt.Sprintf("skrun exited with code %d", exit.ExitCode())}
				}
				return &InternalError{Message: "run skrun", Cause: err}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&lockPath, "lock", "", "Path to lockfile (default: agent-skills.lock)")
	cmd.Flags().StringVar(&authorization, "authorization", "", "skgate execution authorization file for this run (required)")
	cmd.Flags().StringVar(&runID, "run-id", "", "run id the authorization is bound to (required)")
	cmd.Flags().StringVar(&skgateURL, "skgate-url", "", "skgate base URL (default: $"+admission.EnvURL+")")
	cmd.Flags().StringVar(&skgateKeyFile, "skgate-key-file", "", "skgate decision public key file (default: $"+admission.EnvTrustedKeys+")")
	cmd.Flags().StringVar(&tokenFile, "skgate-token-file", "", "skgate runner token file passed to skrun (default: skrun reads SKRUN_SKGATE_TOKEN)")
	cmd.Flags().StringVar(&receipt, "receipt", "", "skrun receipt output path")
	cmd.Flags().StringVar(&workspace, "workspace", "", "skrun workspace directory")
	cmd.Flags().StringVar(&skrunPath, "skrun", "", "skrun binary (default: $"+EnvSkrun+" or skrun on PATH)")
	return cmd
}

type execInputs struct {
	WorkDir, LockPath, Name string
	Cache                   *cache.Cache
	PackageDir              string
	Now                     time.Time
	Authorization, RunID    string
	SkgateURL               string
	SkgateKeyFile           string
	TokenFile               string
	Receipt, Workspace      string
	Skrun                   string
	Command                 []string
}

// planExec performs every pre-hand-off check and returns the skrun invocation.
func planExec(in execInputs) (*execPlan, error) {
	lf, err := lockfile.Read(in.LockPath)
	if err != nil {
		return nil, &UserError{Message: err.Error()}
	}
	sl, ok := lf.Find(in.Name)
	if !ok {
		return nil, &UserError{Message: fmt.Sprintf("skill %q is not in %s", in.Name, in.LockPath)}
	}
	if sl.TreeDigest == "" {
		return nil, fmt.Errorf("skill %s: the lockfile entry has no tree_digest (lockfile version 2 required); run `skpm install` against skgate first", sl.Name)
	}
	if err := treedigest.Validate(sl.TreeDigest); err != nil {
		return nil, err
	}
	id, err := installer.ReadMarker(in.WorkDir, sl.Name)
	if err != nil {
		return nil, fmt.Errorf("skill %s: no install marker (%v); install it with `skpm install` first", sl.Name, err)
	}
	if id.Bypassed || id.Decision == nil {
		return nil, fmt.Errorf("skill %s was installed without a verified skgate decision; refusing the production hand-off", sl.Name)
	}
	if id.TreeDigest != sl.TreeDigest {
		return nil, fmt.Errorf("skill %s: install marker tree digest %s differs from the lockfile %s", sl.Name, id.TreeDigest, sl.TreeDigest)
	}
	keys, err := admission.LoadTrustedKeys(in.SkgateKeyFile)
	if err != nil {
		return nil, err
	}
	p, err := admission.VerifyDecision(*id.Decision, keys, in.Now)
	if err != nil {
		return nil, fmt.Errorf("recorded decision: %w", err)
	}
	if err := p.Expect("sha256:"+sl.SHA256, p.Environment); err != nil {
		return nil, fmt.Errorf("recorded decision: %w", err)
	}
	if p.BoundTreeDigest() != sl.TreeDigest {
		return nil, fmt.Errorf("recorded decision binds tree %q, the lockfile pins %s", p.BoundTreeDigest(), sl.TreeDigest)
	}
	if len(sl.InstalledTo) == 0 {
		return nil, fmt.Errorf("skill %s has no installed_to path", sl.Name)
	}
	artDir := filepath.Join(in.WorkDir, filepath.FromSlash(sl.InstalledTo[0]))
	got, err := treedigest.DigestDirectory(artDir, treedigest.DefaultLimits())
	if err != nil {
		return nil, fmt.Errorf("installed tree %s: %w", artDir, err)
	}
	if got != sl.TreeDigest {
		return nil, fmt.Errorf("installed tree %s has drifted: tree digest %s, admitted %s", artDir, got, sl.TreeDigest)
	}
	// skrun re-derives the tree from the package archive; it chooses the format from the suffix, so the verified bytes get one.
	data, err := os.ReadFile(in.Cache.Path(sl.SHA256))
	if err != nil {
		return nil, fmt.Errorf("package archive is not in the cache (%v); run `skpm install`", err)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != sl.SHA256 {
		return nil, fmt.Errorf("cached package does not match the lockfile sha256 pin")
	}
	form, err := installer.ArchiveForm(*sl, data)
	if err != nil {
		return nil, err
	}
	pkg := filepath.Join(in.PackageDir, sl.Name+"."+string(form))
	if err := os.WriteFile(pkg, data, 0o600); err != nil {
		return nil, err
	}
	args := []string{"exec", "--production",
		"--package", pkg,
		"--artifact-dir", artDir,
		"--authorization", in.Authorization,
		"--run-id", in.RunID,
		"--skgate-url", in.SkgateURL,
		"--skgate-key-file", in.SkgateKeyFile,
		"--environment", p.Environment,
	}
	if in.TokenFile != "" {
		args = append(args, "--skgate-token-file", in.TokenFile)
	}
	if in.Receipt != "" {
		args = append(args, "--receipt", in.Receipt)
	}
	if in.Workspace != "" {
		args = append(args, "--workspace", in.Workspace)
	}
	args = append(args, "--")
	args = append(args, in.Command...)
	return &execPlan{Skrun: in.Skrun, Args: args}, nil
}
