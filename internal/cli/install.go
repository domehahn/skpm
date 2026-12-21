package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"strings"

	"github.com/domehahn/skpm/v2/internal/admission"
	"github.com/domehahn/skpm/v2/internal/cache"
	"github.com/domehahn/skpm/v2/internal/config"
	"github.com/domehahn/skpm/v2/internal/installer"
	"github.com/domehahn/skpm/v2/internal/lockfile"
	"github.com/domehahn/skpm/v2/internal/manifest"
	"github.com/domehahn/skpm/v2/internal/registry"
	"github.com/domehahn/skpm/v2/internal/skill"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
)

func newInstallCmd() *cobra.Command {
	var lockPath string
	var frozenLockfile bool
	var check bool
	var prune bool
	var platform string
	var target string
	var requireAdmission bool
	var environment string

	cmd := &cobra.Command{
		Use:   "install",
		Short: "Install skills from agent-skills.lock (or resolve from agent-skills.yaml)",
		Long: `Installs all pinned skills.

If agent-skills.lock exists, installs exactly what is pinned (deterministic).
If agent-skills.lock is missing but agent-skills.yaml exists, resolves all
versions from the registry, generates a new agent-skills.lock, and installs.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			format := outputFormat()

			cfg, err := config.Load()
			if err != nil {
				return &InternalError{Message: "load config", Cause: err}
			}

			if lockPath == "" {
				lockPath = lockfile.DefaultFilename
			}
			if frozenLockfile {
				if _, err := os.Stat(lockPath); os.IsNotExist(err) {
					return &FrozenLockfileError{Message: fmt.Sprintf("%s does not exist in --frozen-lockfile mode", lockPath)}
				}
				outdated, err := lockfileOutdated(cmd.Context(), cfg, manifest.DefaultFilename, lockPath)
				if err != nil {
					return &FrozenLockfileError{Message: fmt.Sprintf("check lockfile: %v", err)}
				}
				if outdated {
					return &FrozenLockfileError{Message: fmt.Sprintf("%s is inconsistent with %s in --frozen-lockfile mode", lockPath, manifest.DefaultFilename)}
				}
			}

			if err := runProjectHook(cmd, "pre_install"); err != nil {
				return err
			}

			lf, err := resolveLockfile(cmd, lockPath, cfg, frozenLockfile)
			if err != nil {
				return err
			}
			if platform != "" {
				filterLockfileForPlatform(lf, platform)
			}
			fillMissingInstallPaths(lf)
			if len(lf.Skills) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "Nothing to install.")
				return nil
			}
			if check {
				missing := missingInstallPaths(lf, target)
				if len(missing) > 0 {
					return &UserError{Message: fmt.Sprintf("installation incomplete:\n  %s", stringsJoin(missing, "\n  "))}
				}
				fmt.Fprintln(cmd.OutOrStdout(), "Installation is complete.")
				return nil
			}

			c := cache.New(cfg.CacheDir)
			ins, err := newInstaller(cfg, c)
			if err != nil {
				return err
			}

			workDir, _ := os.Getwd()
			if target != "" {
				workDir = target
			}
			opts := installer.Options{
				DryRun:      globalDryRun,
				Concurrency: globalConcurrency,
				WorkDir:     workDir,
			}

			lockfileBytes, _ := os.ReadFile(lockPath)
			lockDigest := ""
			if len(lockfileBytes) > 0 {
				h := sha256.Sum256(lockfileBytes)
				lockDigest = "sha256:" + hex.EncodeToString(h[:])
			}

			log.Debug().Str("lockfile", lockPath).Int("skills", len(lf.Skills)).Msg("installing")

			admitter, _, err := newAdmitter(cmd, cfg, environment)
			if err != nil {
				return err
			}
			opts.LockfileDigest = lockDigest
			opts.Admission = admitter

			result, err := ins.Install(cmd.Context(), lf, opts)
			if err != nil {
				var refused *admission.RefusedError
				if errors.As(err, &refused) || strings.Contains(err.Error(), "admission") {
					return &AdmissionError{Message: err.Error()}
				}
				if errors.Is(err, installer.ErrIntegrity) || strings.Contains(err.Error(), "SHA256 mismatch") {
					return &IntegrityError{Message: fmt.Sprintf("integrity failure during install: %v", err)}
				}
				return &InternalError{Message: "install failed", Cause: err}
			}
			if !globalDryRun && !frozenLockfile && len(result.TreeDigests) > 0 {
				if err := recordTreeDigests(cmd, lockPath, result.TreeDigests); err != nil {
					return &InternalError{Message: "record tree digests in the lockfile", Cause: err}
				}
			}
			if prune && !globalDryRun {
				if err := pruneInstallPaths(workDir, lf); err != nil {
					return &InternalError{Message: "prune installed skills", Cause: err}
				}
			}

			if format == OutputJSON {
				PrintResult(format, CommandResult{
					Success: true,
					Command: "install",
					Data: map[string]interface{}{
						"installed":  result.Installed,
						"from_cache": result.FromCache,
						"skipped":    result.Skipped,
						"dry_run":    globalDryRun,
					},
				})
				return nil
			}

			total := len(result.Installed) + len(result.FromCache)
			if globalDryRun {
				fmt.Fprintf(cmd.OutOrStdout(), "Dry run: would install %d skill(s)\n", len(result.Skipped))
				for _, name := range result.Skipped {
					fmt.Fprintf(cmd.OutOrStdout(), "  - %s\n", name)
				}
				return nil
			}

			_ = runProjectHook(cmd, "post_install")

			fmt.Fprintf(cmd.OutOrStdout(), "Installed %d skill(s)", total)
			if len(result.FromCache) > 0 {
				fmt.Fprintf(cmd.OutOrStdout(), " (%d from cache)", len(result.FromCache))
			}
			fmt.Fprintln(cmd.OutOrStdout())
			for _, name := range append(result.Installed, result.FromCache...) {
				sl, _ := lf.Find(name)
				if sl != nil {
					fmt.Fprintf(cmd.OutOrStdout(), "  ✓ %s@%s\n", name, sl.Version)
				}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&lockPath, "lock", "", "Path to lockfile (default: agent-skills.lock)")
	cmd.Flags().BoolVar(&frozenLockfile, "frozen-lockfile", false, "Fail if manifest and lockfile are inconsistent")
	cmd.Flags().BoolVar(&check, "check", false, "Check whether locked skills are installed without writing files")
	cmd.Flags().BoolVar(&prune, "prune", false, "Remove installed skills no longer present in the lockfile")
	cmd.Flags().StringVar(&platform, "platform", "", "Install only skills compatible with a platform")
	cmd.Flags().StringVar(&target, "target", "", "Install into a target directory")
	cmd.Flags().BoolVar(&requireAdmission, "require-admission", true, "Deprecated no-op: admission is always required")
	_ = cmd.Flags().MarkDeprecated("require-admission", "admission is always enforced")
	cmd.Flags().StringVar(&environment, "environment", "", "Target environment the skgate decision must be bound to (default: $SKPM_ENVIRONMENT or development)")
	return cmd
}

func filterLockfileForPlatform(lf *lockfile.LockFile, platform string) {
	out := lf.Skills[:0]
	for _, sl := range lf.Skills {
		if len(sl.CompatibleWith) == 0 {
			out = append(out, sl)
			continue
		}
		for _, p := range sl.CompatibleWith {
			if string(p) == platform || p == skill.PlatformAll {
				out = append(out, sl)
				break
			}
		}
	}
	lf.Skills = out
}

func missingInstallPaths(lf *lockfile.LockFile, target string) []string {
	workDir, _ := os.Getwd()
	if target != "" {
		workDir = target
	}
	var missing []string
	for _, sl := range lf.Skills {
		for _, p := range sl.InstalledTo {
			if _, err := os.Stat(filepath.Join(workDir, p, "SKILL.md")); err != nil {
				missing = append(missing, fmt.Sprintf("%s: %s", sl.Name, p))
			}
		}
	}
	return missing
}

func fillMissingInstallPaths(lf *lockfile.LockFile) {
	for i := range lf.Skills {
		if len(lf.Skills[i].InstalledTo) > 0 {
			continue
		}
		platforms := lf.Skills[i].CompatibleWith
		if len(platforms) == 0 {
			platforms = []skill.Platform{skill.PlatformAll}
		}
		paths, err := installer.ResolvePaths(lf.Skills[i].Name, platforms)
		if err == nil {
			lf.Skills[i].InstalledTo = paths
		}
	}
}

// resolveLockfile returns a ready-to-install LockFile.
// If the lockfile exists it is read directly.
// If it is missing but agent-skills.yaml exists, versions are resolved from
// the registry, a new lockfile is written, and that lockfile is returned.
func resolveLockfile(cmd *cobra.Command, lockPath string, cfg *config.Config, frozen bool) (*lockfile.LockFile, error) {
	if _, err := os.Stat(lockPath); err == nil {
		lf, err := lockfile.Read(lockPath)
		if err != nil {
			return nil, &UserError{Message: fmt.Sprintf("read lockfile: %v", err)}
		}
		return lf, nil
	}

	if frozen {
		return nil, &FrozenLockfileError{Message: fmt.Sprintf("lockfile %s missing in --frozen-lockfile mode", lockPath)}
	}

	// lockfile missing — try manifest
	mf, err := manifest.Read(manifest.DefaultFilename)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, &UserError{Message: fmt.Sprintf(
				"neither %s nor %s found\nRun 'skpm init' to get started.",
				lockPath, manifest.DefaultFilename,
			)}
		}
		return nil, &UserError{Message: fmt.Sprintf("read manifest: %v", err)}
	}

	if len(mf.Skills) == 0 {
		lf := lockfile.New()
		return lf, nil
	}

	fmt.Fprintf(cmd.OutOrStdout(), "agent-skills.lock not found — resolving from %s\n\n", manifest.DefaultFilename)

	lf, err := resolveManifest(cmd, mf, cfg)
	if err != nil {
		return nil, err
	}

	if err := lf.Write(lockPath); err != nil {
		return nil, &InternalError{Message: "write lockfile", Cause: err}
	}
	fmt.Fprintf(cmd.OutOrStdout(), "✓ Generated %s\n\n", lockPath)
	return lf, nil
}

// resolveManifest contacts the registry for each skill entry and builds a LockFile.
func resolveManifest(cmd *cobra.Command, mf *manifest.ManifestFile, cfg *config.Config) (*lockfile.LockFile, error) {
	lf := lockfile.New()

	for _, entry := range mf.Skills {
		src := entry.Source
		if src == "" {
			src = cfg.DefaultRegistry
		}
		if src == "" {
			return nil, &UserError{Message: fmt.Sprintf(
				"skill %q has no source and no default_registry is configured", entry.Name,
			)}
		}

		reg, err := registry.New(src, cfg)
		if err != nil {
			return nil, &UserError{Message: fmt.Sprintf("registry for %q: %v", entry.Name, err)}
		}

		fmt.Fprintf(cmd.OutOrStdout(), "  Resolving %s", entry.Name)
		if entry.Version != "" {
			fmt.Fprintf(cmd.OutOrStdout(), "@%s", entry.Version)
		}
		fmt.Fprintln(cmd.OutOrStdout(), " ...")

		artifact, err := reg.Resolve(cmd.Context(), registry.ResolveRequest{
			Ref:        registry.ParseSkillRef(entry.Name, ""),
			Constraint: entry.Version,
		})
		if err != nil {
			return nil, &UserError{Message: fmt.Sprintf("resolve %s: %v", entry.Name, err)}
		}

		lf.Upsert(lockfile.SkillLock{
			Name:           entry.Name,
			Namespace:      artifact.Namespace,
			Version:        artifact.Version,
			Source:         src,
			RegistryType:   artifact.RegistryType,
			DownloadURL:    artifact.DownloadURL,
			Artifact:       artifact.Artifact,
			SHA256:         artifact.SHA256,
			PackageType:    artifact.PackageType,
			CompatibleWith: artifact.CompatibleWith,
			Metadata:       artifact.Metadata,
		})
	}
	return lf, nil
}

// recordTreeDigests writes the verified tree digests of this install into the lockfile on disk (skillspec lockfile.md: a lockfile that
// records any tree_digest is version 2 and records it for every entry; lockfile.Write enforces that). The file is re-read so that
// in-memory changes of this run (platform filter, defaulted install paths) are not persisted. Only digests bound to a verified source (the
// signed decision, the signed evidence or the existing pin) reach here, never a value computed from the bytes on disk alone.
func recordTreeDigests(cmd *cobra.Command, lockPath string, digests map[string]string) error {
	if _, err := os.Stat(lockPath); err != nil {
		return nil
	}
	lf, err := lockfile.Read(lockPath)
	if err != nil {
		return err
	}
	changed := false
	for i := range lf.Skills {
		if d, ok := digests[lf.Skills[i].Name]; ok && lf.Skills[i].TreeDigest != d {
			lf.Skills[i].TreeDigest = d
			changed = true
		}
	}
	if !changed {
		return nil
	}
	if err := lf.Write(lockPath); err != nil {
		return err
	}
	if lf.Version >= 2 {
		fmt.Fprintf(cmd.ErrOrStderr(), "Recorded verified tree digests in %s (lockfile version %d)\n", lockPath, lf.Version)
	}
	return nil
}
