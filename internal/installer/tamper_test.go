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
	"strings"
	"testing"

	"github.com/domehahn/skpm/v2/internal/admission"
	"github.com/domehahn/skpm/v2/internal/cache"
	"github.com/domehahn/skpm/v2/internal/lockfile"
	"github.com/domehahn/skpm/v2/internal/treedigest"
)

type fixedTree struct{ tree string }

func (f fixedTree) Admit(context.Context, admission.Subject) (*admission.Admitted, error) {
	return &admission.Admitted{DecisionID: "dec", Environment: "staging", TreeDigest: f.tree}, nil
}

func tgz(t *testing.T, files map[string]string) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, n := range []string{"SKILL.md", "data.txt"} {
		_ = tw.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(files[n]))})
		_, _ = tw.Write([]byte(files[n]))
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

// A one-byte change to the installed tree after extraction (a concurrent writer, a buggy extractor) fails the install and rolls it back: the
// previous content is restored and no marker is written.
func TestOneByteTamperAfterExtractRollsBack(t *testing.T) {
	files := map[string]string{"SKILL.md": "# skill\n", "data.txt": "payload"}
	pkg := tgz(t, files)
	sum := sha256.Sum256(pkg)
	pkgPath := filepath.Join(t.TempDir(), "demo.tgz")
	if err := os.WriteFile(pkgPath, pkg, 0o644); err != nil {
		t.Fatal(err)
	}
	tree := treedigest.Frame([]treedigest.File{{Path: "SKILL.md", Data: []byte(files["SKILL.md"])}, {Path: "data.txt", Data: []byte(files["data.txt"])}})

	for _, previous := range []bool{false, true} {
		work := t.TempDir()
		dest := filepath.Join(work, "skills", "demo")
		if previous {
			if err := os.MkdirAll(dest, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dest, "SKILL.md"), []byte("old"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		afterExtract = func(dir string) {
			p := filepath.Join(dir, "data.txt")
			b, _ := os.ReadFile(p)
			b[0] ^= 0x01
			_ = os.WriteFile(p, b, 0o644)
		}
		lf := lockfile.New()
		lf.Upsert(lockfile.SkillLock{Name: "demo", Version: "1.0.0", Source: "local", DownloadURL: pkgPath, PackageType: "tgz",
			SHA256: hex.EncodeToString(sum[:]), InstalledTo: []string{"skills/demo"}})
		_, err := New(cache.New(t.TempDir())).Install(context.Background(), lf, Options{WorkDir: work, Admission: fixedTree{tree: tree}})
		afterExtract = nil
		if err == nil {
			t.Fatal("tampered install succeeded")
		}
		if !errors.Is(err, ErrIntegrity) {
			t.Fatalf("a verification failure must be reported as ErrIntegrity (with its cause), got %v", err)
		}
		if previous {
			b, rerr := os.ReadFile(filepath.Join(dest, "SKILL.md"))
			if rerr != nil || string(b) != "old" {
				t.Fatalf("previous install not restored: %q %v", b, rerr)
			}
			if _, err := os.Stat(filepath.Join(dest, "data.txt")); !os.IsNotExist(err) {
				t.Fatal("tampered file left behind")
			}
		} else if _, err := os.Stat(dest); !os.IsNotExist(err) {
			t.Fatalf("tampered tree left installed: %v", err)
		}
		if _, err := os.Stat(MarkerPath(work, "demo")); !os.IsNotExist(err) {
			t.Fatal("marker written for a rolled-back install")
		}
		left, _ := filepath.Glob(filepath.Join(work, "skills", ".demo~skpm-staging-*"))
		if len(left) != 0 {
			t.Fatalf("staging/backup left behind: %v", left)
		}
	}
}

// A wrong lockfile tree_digest is a verification refusal (ErrIntegrity), not an opaque internal error, and nothing is installed.
func TestLockfileTreeDigestMismatchIsAnIntegrityError(t *testing.T) {
	files := map[string]string{"SKILL.md": "# skill\n", "data.txt": "payload"}
	pkg := tgz(t, files)
	sum := sha256.Sum256(pkg)
	pkgPath := filepath.Join(t.TempDir(), "demo.tgz")
	if err := os.WriteFile(pkgPath, pkg, 0o644); err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	lf := lockfile.New()
	lf.Upsert(lockfile.SkillLock{Name: "demo", Version: "1.0.0", Source: "local", DownloadURL: pkgPath, PackageType: "tgz",
		SHA256: hex.EncodeToString(sum[:]), TreeDigest: "sha256:" + strings.Repeat("0", 64), InstalledTo: []string{"skills/demo"}})
	_, err := New(cache.New(t.TempDir())).Install(context.Background(), lf, Options{WorkDir: work, Admission: fixedTree{}})
	if err == nil || !errors.Is(err, ErrIntegrity) || !strings.Contains(err.Error(), "tree digest mismatch") {
		t.Fatalf("want an ErrIntegrity tree digest mismatch, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(work, "skills", "demo")); !os.IsNotExist(err) {
		t.Fatal("installed although the tree digest is not the pinned one")
	}
}
