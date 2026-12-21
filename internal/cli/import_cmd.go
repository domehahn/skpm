package cli

import (
	"archive/zip"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/domehahn/skpm/v2/internal/admission"
	"github.com/domehahn/skpm/v2/internal/archive"
	"github.com/domehahn/skpm/v2/internal/cache"
	"github.com/domehahn/skpm/v2/internal/config"
	"github.com/domehahn/skpm/v2/internal/installer"
	"github.com/domehahn/skpm/v2/internal/lockfile"
	"github.com/domehahn/skpm/v2/internal/skill"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

func newImportCmd() *cobra.Command {
	var platforms []string
	var target string
	var updateLock bool
	var environment string

	cmd := &cobra.Command{
		Use:   "import <zipfile>",
		Short: "Install a skill from a local ZIP file (air-gapped / CI artifact)",
		Long: `Extracts a skill ZIP artifact into the project without contacting a registry.

The skill name and platforms are read from skill.yaml inside the ZIP.
Use --platform to override the platform list.

The lockfile is updated with a "local" source entry unless --no-lock is passed.

Examples:
  skpm import dist/my-skill-1.2.0.zip
  skpm import artifact.zip --platform claude-code --platform gitlab-duo`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			zipPath, err := filepath.Abs(args[0])
			if err != nil {
				return err
			}
			if _, err := os.Stat(zipPath); err != nil {
				return &UserError{Message: fmt.Sprintf("file not found: %s", zipPath)}
			}

			sy, err := readSkillYAMLFromZip(zipPath)
			if err != nil {
				return err
			}
			if sy.Name == "" {
				return &UserError{Message: "skill.yaml inside the ZIP must declare a name"}
			}
			if sy.Version == "" {
				return &UserError{Message: "skill.yaml inside the ZIP must declare a version"}
			}

			plats := sy.CompatibleWith
			if len(platforms) > 0 {
				plats = make([]skill.Platform, len(platforms))
				for i, p := range platforms {
					plats[i] = skill.Platform(p)
				}
			}
			if len(plats) == 0 {
				plats = []skill.Platform{skill.PlatformAll}
			}

			installPaths, err := installer.ResolvePaths(sy.Name, plats)
			if err != nil {
				return &UserError{Message: fmt.Sprintf("resolve paths: %v", err)}
			}

			workDir, _ := os.Getwd()
			if target != "" {
				workDir = target
			}

			sha, err := sha256File(zipPath)
			if err != nil {
				return &InternalError{Message: "hash ZIP", Cause: err}
			}

			// A local ZIP is admitted like a registry package: its signed evidence must be delivered out of band
			// ($SKPM_EVIDENCE_DIR/<sha256>.json) and skgate must ALLOW exactly this digest.
			cfg, err := config.Load()
			if err != nil {
				return &InternalError{Message: "load config", Cause: err}
			}
			admitter, _, err := newAdmitter(cmd, cfg, environment)
			if err != nil {
				return err
			}
			adm, err := admitter.Admit(cmd.Context(), admission.Subject{Name: sy.Name, Version: sy.Version, Source: "local", Digest: sha})
			if err != nil {
				return &AdmissionError{Message: fmt.Sprintf("admission failed, nothing was installed: %v", err)}
			}

			if globalDryRun {
				fmt.Fprintf(cmd.OutOrStdout(), "Dry run: would import %s@%s from %s\n", sy.Name, sy.Version, zipPath)
				for _, p := range installPaths {
					fmt.Fprintf(cmd.OutOrStdout(), "  → %s\n", p)
				}
				return nil
			}

			// Installed through the verifying installer: the packaging root is stripped exactly per skillspec tree-digest §4.6 (a single
			// top-level directory containing SKILL.md), not by a shared-prefix heuristic, so the installed tree has the admitted tree digest.
			entry := lockfile.SkillLock{Name: sy.Name, Version: sy.Version, Source: "local", DownloadURL: zipPath, SHA256: sha, PackageType: "zip",
				CompatibleWith: plats, InstalledTo: installPaths}
			tree, err := installAdmitted(cmd, cfg, cache.New(cfg.CacheDir), entry, adm, workDir)
			if err != nil {
				return err
			}
			for _, p := range installPaths {
				fmt.Fprintf(cmd.OutOrStdout(), "installed  %s\n", p)
			}

			if updateLock {
				lf, _ := lockfile.Read(lockfile.DefaultFilename)
				if lf == nil {
					lf = lockfile.New()
				}
				lf.Upsert(lockfile.SkillLock{
					Name:           sy.Name,
					Version:        sy.Version,
					Source:         "local",
					DownloadURL:    zipPath,
					SHA256:         sha,
					TreeDigest:     tree,
					PackageType:    "zip",
					CompatibleWith: plats,
					InstalledTo:    installPaths,
				})
				if err := lf.Write(lockfile.DefaultFilename); err != nil {
					return &InternalError{Message: "update lockfile", Cause: err}
				}
				fmt.Fprintf(cmd.OutOrStdout(), "updated  %s\n", lockfile.DefaultFilename)
			}

			fmt.Fprintf(cmd.OutOrStdout(), "\nImported %s@%s (%d path(s))\n", sy.Name, sy.Version, len(installPaths))
			return nil
		},
	}

	cmd.Flags().StringArrayVar(&platforms, "platform", nil, "Override compatible platforms")
	cmd.Flags().StringVar(&target, "target", "", "Install into a target directory (default: current dir)")
	cmd.Flags().StringVar(&environment, "environment", "", "Target environment the skgate decision must be bound to (default: $SKPM_ENVIRONMENT or development)")
	cmd.Flags().BoolVar(&updateLock, "lock", true, "Update agent-skills.lock with a local source entry")
	return cmd
}

// readSkillYAMLFromZip extracts skill.yaml from a ZIP archive and unmarshals it.
func readSkillYAMLFromZip(zipPath string) (*skill.SkillYAML, error) {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, &UserError{Message: fmt.Sprintf("open ZIP %s: %v", zipPath, err)}
	}
	defer r.Close()

	prefix := archive.CommonPrefix(r.File)

	for _, f := range r.File {
		name := f.Name
		if prefix != "" {
			name = strings.TrimPrefix(name, prefix)
		}
		if name != "skill.yaml" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, &InternalError{Message: "open skill.yaml in ZIP", Cause: err}
		}
		defer rc.Close()

		var sy skill.SkillYAML
		if err := yaml.NewDecoder(rc).Decode(&sy); err != nil {
			return nil, &UserError{Message: fmt.Sprintf("parse skill.yaml in ZIP: %v", err)}
		}
		return &sy, nil
	}
	return nil, &UserError{Message: "ZIP does not contain skill.yaml"}
}
