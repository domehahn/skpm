package lockfile

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/domehahn/sklib/spec"
	"gopkg.in/yaml.v3"
)

const (
	DefaultFilename = "agent-skills.lock"
	// currentVersion is what New writes. A lockfile that records tree digests is written as version 2 (see Write).
	currentVersion = spec.LockVersion1
	// maxVersion is the newest lockfile format skpm reads (skillspec docs/lockfile.md).
	maxVersion = spec.LockVersion2
)

// SkillLock is aliased from sklib/spec so the canonical lockfile schema is
// shared across skpm, skcr, and SkillForge.
type SkillLock = spec.LockedSkill

type LockFile struct {
	Version     int         `yaml:"version"`
	GeneratedBy string      `yaml:"generated_by,omitempty"`
	ResolvedAt  string      `yaml:"resolved_at,omitempty"`
	Skills      []SkillLock `yaml:"skills"`
}

func New() *LockFile {
	return &LockFile{Version: currentVersion}
}

func Read(path string) (*LockFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read lockfile %s: %w", path, err)
	}
	lf := &LockFile{}
	if err := yaml.Unmarshal(data, lf); err != nil {
		return nil, fmt.Errorf("parse lockfile %s: %w", path, err)
	}
	if lf.Version == 0 {
		lf.Version = currentVersion
	}
	if lf.Version > maxVersion || !spec.IsKnownLockVersion(lf.Version) {
		return nil, fmt.Errorf("unsupported lockfile schema version %d (max supported: %d)", lf.Version, maxVersion)
	}
	if err := lf.Validate(); err != nil {
		return nil, fmt.Errorf("lockfile %s: %w", path, err)
	}
	return lf, nil
}

// Validate applies the tree_digest rules of skillspec docs/lockfile.md: tree_digest is validated wherever it appears (version 1 too), and
// version 2 requires it in every entry.
func (lf *LockFile) Validate() error {
	for _, s := range lf.Skills {
		if s.TreeDigest != "" || lf.Version >= spec.LockVersion2 {
			if err := spec.ValidateTreeDigest(s.TreeDigest); err != nil {
				return fmt.Errorf("skill %s: %w", s.Name, err)
			}
		}
	}
	return nil
}

// normalizeVersion applies the writer rule of docs/lockfile.md: a lockfile that records a tree_digest for any entry is version 2 and records
// it for every entry. A mix cannot be written as either version; in that case the tree digests are not written (version 1) and a
// warning is returned. That never weakens installation: skpm recomputes the tree digest and binds it to the admitted decision on every
// install and writes it back then.
func (lf *LockFile) normalizeVersion() string {
	with := 0
	for _, s := range lf.Skills {
		if s.TreeDigest != "" {
			with++
		}
	}
	switch {
	case with > 0 && with == len(lf.Skills):
		lf.Version = spec.LockVersion2
	case with == 0:
		if lf.Version == 0 || lf.Version == spec.LockVersion2 {
			lf.Version = spec.LockVersion1
		}
	default:
		for i := range lf.Skills {
			lf.Skills[i].TreeDigest = ""
		}
		lf.Version = spec.LockVersion1
		return fmt.Sprintf("lockfile: only %d of %d entries have a verified tree_digest; written as version 1 without tree digests (run `skpm install` to record them)", with, len(lf.Skills))
	}
	return ""
}

// Write writes the lockfile atomically. The version follows the tree_digest writer rule (normalizeVersion).
func (lf *LockFile) Write(path string) error {
	lf.Sort()
	if warn := lf.normalizeVersion(); warn != "" {
		fmt.Fprintln(os.Stderr, "warning: "+warn)
	}
	if err := lf.Validate(); err != nil {
		return err
	}
	data, err := yaml.Marshal(lf)
	if err != nil {
		return fmt.Errorf("marshal lockfile: %w", err)
	}

	tmp := path + ".tmp"
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create lockfile dir: %w", err)
	}
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return fmt.Errorf("write lockfile tmp: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("atomic rename lockfile: %w", err)
	}
	return nil
}

func (lf *LockFile) Sort() {
	sort.SliceStable(lf.Skills, func(i, j int) bool {
		return lf.Skills[i].Name < lf.Skills[j].Name
	})
	for i := range lf.Skills {
		sort.Strings(lf.Skills[i].InstalledTo)
	}
}

func (lf *LockFile) Upsert(lock SkillLock) {
	for i, s := range lf.Skills {
		if s.Name == lock.Name {
			lf.Skills[i] = lock
			return
		}
	}
	lf.Skills = append(lf.Skills, lock)
}

func (lf *LockFile) Find(name string) (*SkillLock, bool) {
	for i := range lf.Skills {
		if lf.Skills[i].Name == name {
			return &lf.Skills[i], true
		}
	}
	return nil, false
}

func (lf *LockFile) Remove(name string) bool {
	for i, s := range lf.Skills {
		if s.Name == name {
			lf.Skills = append(lf.Skills[:i], lf.Skills[i+1:]...)
			return true
		}
	}
	return false
}
