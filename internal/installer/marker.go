package installer

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/domehahn/skpm/v2/internal/admission"
	"github.com/domehahn/skpm/v2/internal/lockfile"
)

// The install marker lives OUTSIDE the installed tree (skillspec tree-digest §4.7, lockfile.md rule 4): a file inside the tree would change
// its tree digest, and skrun and skwatch digest everything in the directory.
const (
	// MarkerDirName is the marker directory relative to the project (work) directory.
	MarkerDirName = ".skpm/installed"
	// LegacyMarkerName is the marker skpm < 2.x wrote INTO the installed directory. MigrateLegacyMarkers moves it out.
	LegacyMarkerName = ".skpm-installed.json"
	// MarkerSchemaVersion 2.0 is the out-of-tree marker with the verified tree digest.
	MarkerSchemaVersion = "2.0"
)

type MaterializedIdentity struct {
	SchemaVersion string `json:"schema_version"`
	Package       string `json:"package"`
	PackageDigest string `json:"package_digest"`
	PackageType   string `json:"package_type,omitempty"`
	// CompiledDigest, TreeDigest and ArtifactDigest are the skillspec tree digest of the installed directory (they are the same value; the
	// first and last are kept for older readers).
	CompiledDigest      string   `json:"compiled_digest"`
	TreeDigest          string   `json:"tree_digest,omitempty"`
	Registry            string   `json:"registry"`
	InstalledPath       string   `json:"installed_path"`
	InstalledPaths      []string `json:"installed_paths,omitempty"`
	LockfileDigest      string   `json:"lockfile_digest,omitempty"`
	AdmissionDecisionID string   `json:"admission_decision_id,omitempty"`
	Environment         string   `json:"environment,omitempty"`
	// Decision is the verified skgate Decision Contract v1 envelope this install was admitted with (`skpm exec` re-verifies it).
	Decision *admission.Envelope `json:"decision,omitempty"`
	Bypassed bool                `json:"admission_bypassed,omitempty"`
	// Migrated marks a marker moved out of an installed tree by MigrateLegacyMarkers; its digests were not re-established.
	Migrated bool `json:"migrated,omitempty"`
	// Backwards compatibility fields
	Name             string `json:"name,omitempty"`
	Version          string `json:"version,omitempty"`
	ArtifactDigest   string `json:"artifact_digest,omitempty"`
	MaterializedPath string `json:"materialized_path,omitempty"`
	Verified         bool   `json:"verified"`
}

var plainName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// MarkerPath is where the install marker of skill name lives: <workDir>/.skpm/installed/<name>.json.
func MarkerPath(workDir, name string) string {
	file := name
	if !plainName.MatchString(name) || strings.Contains(name, "..") {
		file = "x-" + hex.EncodeToString([]byte(name))
	}
	return filepath.Join(workDir, filepath.FromSlash(MarkerDirName), file+".json")
}

func writeMarker(workDir string, id MaterializedIdentity) error {
	p := MarkerPath(workDir, id.Name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(id, "", "  ")
	if err != nil {
		return err
	}
	tmp := p + ".part"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// ReadMarker reads the out-of-tree install marker of a skill.
func ReadMarker(workDir, name string) (*MaterializedIdentity, error) {
	data, err := os.ReadFile(MarkerPath(workDir, name))
	if err != nil {
		return nil, err
	}
	var id MaterializedIdentity
	if err := json.Unmarshal(data, &id); err != nil {
		return nil, fmt.Errorf("install marker of %s: %w", name, err)
	}
	return &id, nil
}

// ReadAllMarkers returns every out-of-tree install marker of a project.
func ReadAllMarkers(workDir string) ([]MaterializedIdentity, error) {
	dir := filepath.Join(workDir, filepath.FromSlash(MarkerDirName))
	ents, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []MaterializedIdentity
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		var id MaterializedIdentity
		if json.Unmarshal(data, &id) == nil {
			out = append(out, id)
		}
	}
	return out, nil
}

// MigrateLegacyMarkers moves markers that older skpm versions wrote INTO installed directories (<dest>/.skpm-installed.json) out of the tree
// to MarkerPath. The moved marker is flagged Migrated and not Verified: its digest was computed with the old, non-conforming algorithm, so
// the next `skpm install` re-establishes it. A newer out-of-tree marker is never overwritten; the legacy file is removed from the tree in
// either case. It returns the legacy files it handled. dry reports without changing anything.
func MigrateLegacyMarkers(workDir string, lf *lockfile.LockFile, dry bool) ([]string, error) {
	var handled []string
	for _, sl := range lf.Skills {
		for _, dest := range sl.InstalledTo {
			abs, err := safeInstallPath(workDir, dest)
			if err != nil {
				continue
			}
			legacy := filepath.Join(abs, LegacyMarkerName)
			st, err := os.Lstat(legacy)
			if err != nil || !st.Mode().IsRegular() {
				continue
			}
			handled = append(handled, legacy)
			if dry {
				continue
			}
			if _, err := os.Stat(MarkerPath(workDir, sl.Name)); errors.Is(err, fs.ErrNotExist) {
				var id MaterializedIdentity
				if data, err := os.ReadFile(legacy); err == nil {
					_ = json.Unmarshal(data, &id)
				}
				id.Name = sl.Name
				id.Version = sl.Version
				id.SchemaVersion = MarkerSchemaVersion
				id.Migrated = true
				id.Verified = false
				id.CompiledDigest, id.ArtifactDigest, id.TreeDigest = "", "", "" // old unframed digest: not a tree digest
				if id.InstalledPath == "" {
					id.InstalledPath = abs
				}
				if err := writeMarker(workDir, id); err != nil {
					return handled, err
				}
			}
			if err := os.Remove(legacy); err != nil {
				return handled, err
			}
		}
	}
	return handled, nil
}
