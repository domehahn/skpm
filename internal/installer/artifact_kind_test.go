package installer

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/domehahn/skpm/v2/internal/cache"
	"github.com/domehahn/skpm/v2/internal/lockfile"
	"github.com/domehahn/skpm/v2/internal/treedigest"
)

func tgzOf(files map[string]string) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		_ = tw.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(files[n]))})
		_, _ = tw.Write([]byte(files[n]))
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

const hookYAML = "name: demo\nversion: 1.0.0\ndescription: d\ncompatible_with: [generic]\nkind: hook\nhook:\n  events: [PreToolUse]\n  input_contracts: [PreToolUse/v1]\n  output_contract: hook-decision/v1\n  command: [bin/hook]\n  timeout_seconds: 30\n"

// install runs a full install of files as skill "demo", admitted with exactly the tree digest of the package (the admission is not what
// refuses here).
func install(t *testing.T, files map[string]string) (string, error) {
	t.Helper()
	pkg := tgzOf(files)
	sum := sha256.Sum256(pkg)
	pkgPath := filepath.Join(t.TempDir(), "demo.tgz")
	if err := os.WriteFile(pkgPath, pkg, 0o644); err != nil {
		t.Fatal(err)
	}
	var tf []treedigest.File
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		tf = append(tf, treedigest.File{Path: n, Data: []byte(files[n])})
	}
	work := t.TempDir()
	lf := lockfile.New()
	lf.Upsert(lockfile.SkillLock{Name: "demo", Version: "1.0.0", Source: "local", DownloadURL: pkgPath, PackageType: "tgz",
		SHA256: hex.EncodeToString(sum[:]), InstalledTo: []string{"skills/demo"}})
	_, err := New(cache.New(t.TempDir())).Install(context.Background(), lf, Options{WorkDir: work, Admission: fixedTree{tree: treedigest.Frame(tf)}})
	return work, err
}

// A hook package is never installed as a skill, even when the admission and every digest are in order; nothing is written.
func TestHookPackageIsNeverInstalledAsASkill(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"hook package":                       {"SKILL.md": "# hook\n", "skill.yaml": hookYAML, "bin/hook": "#!/bin/sh\n"},
		"hook declared in a secondary file":  {"SKILL.md": "# s\n", "skill.yaml": "name: demo\nversion: 1.0.0\n", "skil.yaml": hookYAML, "bin/hook": "x"},
		"unknown kind":                       {"SKILL.md": "# s\n", "skill.yaml": "name: demo\nkind: plugin\n"},
		"kind declared twice":                {"SKILL.md": "# s\n", "skill.yaml": "name: demo\nkind: skill\nkind: hook\n"},
		"unreadable manifest":                {"SKILL.md": "# s\n", "skill.yaml": "name: [demo\n"},
		"hook contract without kind":         {"SKILL.md": "# s\n", "skill.yaml": "name: demo\nhook:\n  events: [E]\n"},
		"manifest under another letter case": {"SKILL.md": "# s\n", "Skill.yaml": hookYAML, "bin/hook": "x"},
	} {
		work, err := install(t, files)
		if err == nil || !errors.Is(err, ErrNotASkill) {
			t.Errorf("%s: err = %v, want ErrNotASkill", name, err)
		}
		if _, serr := os.Stat(filepath.Join(work, "skills", "demo")); !os.IsNotExist(serr) {
			t.Errorf("%s: something was installed", name)
		}
		if _, serr := os.Stat(MarkerPath(work, "demo")); !os.IsNotExist(serr) {
			t.Errorf("%s: a marker was written", name)
		}
	}
}

// Skill packages install as before: without a manifest, with one, and with the explicit `kind: skill`.
func TestSkillPackagesStillInstall(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"no manifest":         {"SKILL.md": "# s\n", "data.txt": "x"},
		"manifest":            {"SKILL.md": "# s\n", "skill.yaml": "name: demo\nversion: 1.0.0\n"},
		"explicit kind skill": {"SKILL.md": "# s\n", "skill.yaml": "name: demo\nversion: 1.0.0\nkind: skill\n"},
	} {
		work, err := install(t, files)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if _, serr := os.Stat(filepath.Join(work, "skills", "demo", "SKILL.md")); serr != nil {
			t.Errorf("%s: not installed: %v", name, serr)
		}
	}
}
