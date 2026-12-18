package treedigest

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// The vectors are vendored from skillspec (testdata/treedigest/SOURCE.md names the commit). Every vector must pass: a different digest, a
// refusal where a digest is expected, or a digest where a refusal is expected all fail. Expected values are never "fixed" from this code.

const goldenDigest = "sha256:0dc5d8a2fb332ca98a49a9d5ec09d1bf0c87a6e85a9c9ebac74e35ffdb6f45c8"

type vectorFile struct {
	Spec          string         `json:"spec"`
	SpecVersion   int            `json:"spec_version"`
	GoldenDigest  string         `json:"golden_digest"`
	DefaultLimits map[string]int `json:"default_limits"`
	Vectors       []vector       `json:"vectors"`
}

type vector struct {
	ID         string         `json:"id"`
	Form       string         `json:"form"`
	ArchiveB64 string         `json:"archive_b64"`
	Tree       []treeEntry    `json:"tree"`
	Limits     map[string]int `json:"limits"`
	Requires   []string       `json:"requires"`
	Expect     struct {
		Digest  string `json:"digest"`
		Refusal string `json:"refusal"`
	} `json:"expect"`
}

type treeEntry struct {
	Path    string `json:"path"`
	Type    string `json:"type"`
	DataB64 string `json:"data_b64"`
	Target  string `json:"target"`
}

func loadVectors(t *testing.T) vectorFile {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "treedigest", "tree-digest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vf vectorFile
	if err := json.Unmarshal(data, &vf); err != nil {
		t.Fatal(err)
	}
	return vf
}

func limitsFor(vf vectorFile, v vector) Limits {
	m := map[string]int{}
	for k, x := range vf.DefaultLimits {
		m[k] = x
	}
	for k, x := range v.Limits {
		m[k] = x
	}
	return Limits{
		MaxArchiveBytes: int64(m["max_archive_bytes"]), MaxFileBytes: int64(m["max_file_bytes"]), MaxTotalBytes: int64(m["max_total_bytes"]),
		MaxEntries: m["max_entries"], MaxHeaderBytes: int64(m["max_header_bytes"]),
	}
}

func TestVectorFileIsTheOnePinned(t *testing.T) {
	vf := loadVectors(t)
	if vf.GoldenDigest != goldenDigest {
		t.Fatalf("golden digest %s", vf.GoldenDigest)
	}
	if vf.SpecVersion != 1 {
		t.Fatalf("spec_version %d", vf.SpecVersion)
	}
	if len(vf.Vectors) != 86 {
		t.Fatalf("want the 86 vectors of skillspec 6713047, got %d", len(vf.Vectors))
	}
	if d := DefaultLimits(); limitsFor(vf, vector{}) != d {
		t.Fatalf("default limits differ from the vector file: %+v", limitsFor(vf, vector{}))
	}
}

func TestAllVectors(t *testing.T) {
	vf := loadVectors(t)
	ran := 0
	for _, v := range vf.Vectors {
		v := v
		t.Run(v.ID, func(t *testing.T) {
			lim := limitsFor(vf, v)
			var got string
			var err error
			switch v.Form {
			case "tgz", "zip":
				raw, derr := base64.StdEncoding.DecodeString(v.ArchiveB64)
				if derr != nil {
					t.Fatal(derr)
				}
				got, err = DigestArchive("package."+v.Form, raw, lim)
			case "tree":
				root := filepath.Join(t.TempDir(), "tree")
				if err := os.Mkdir(root, 0o755); err != nil {
					t.Fatal(err)
				}
				for _, e := range v.Tree {
					p := filepath.Join(root, filepath.FromSlash(e.Path))
					if runtime.GOOS != "windows" {
						p = root + "/" + e.Path // a backslash is a literal name character on POSIX
					}
					if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
						t.Fatal(err)
					}
					switch e.Type {
					case "file":
						b, _ := base64.StdEncoding.DecodeString(e.DataB64)
						if err := os.WriteFile(p, b, 0o644); err != nil {
							t.Fatal(err)
						}
					case "dir":
						if err := os.MkdirAll(p, 0o755); err != nil {
							t.Fatal(err)
						}
					case "symlink":
						if err := os.Symlink(e.Target, p); err != nil {
							t.Skipf("symlinks unavailable: %v", err)
						}
					default:
						t.Fatalf("unknown tree entry type %q", e.Type)
					}
				}
				for _, req := range v.Requires {
					if !fsHas(t, root, req, v) {
						t.Skipf("file system lacks %s", req)
					}
				}
				got, err = DigestDirectory(root, lim)
			default:
				t.Fatalf("unknown form %q", v.Form)
			}
			ran++
			if v.Expect.Refusal != "" {
				if err == nil {
					t.Fatalf("expected refusal %s, got digest %s", v.Expect.Refusal, got)
				}
				if code := RefusalCode(err); code != v.Expect.Refusal {
					t.Fatalf("expected refusal %s, got %v", v.Expect.Refusal, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("expected digest %s, got %v", v.Expect.Digest, err)
			}
			if got != v.Expect.Digest {
				t.Fatalf("digest %s, want %s", got, v.Expect.Digest)
			}
		})
	}
}

// fsHas reports whether the tree a `requires` vector created really holds the distinct names (case-sensitive, normalization-preserving).
func fsHas(t *testing.T, root, req string, v vector) bool {
	switch req {
	case "posix_fs":
		return runtime.GOOS != "windows"
	case "case_sensitive_fs", "normalization_preserving_fs":
		entries, err := os.ReadDir(root)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, e := range v.Tree {
			if e.Type == "file" {
				n++
			}
		}
		return len(entries) == n
	}
	return false
}

func TestGoldenDirectoryAndFraming(t *testing.T) {
	files := []File{
		{"SKILL.md", []byte("# skill\n")}, {"scripts/run.sh", []byte("#!/bin/sh\necho hi\n")}, {"a/b/c.txt", []byte("deep\n")},
		{"empty.txt", nil}, {"B.md", []byte("upper")}, {"Ünï.txt", []byte("unicode name")}, {"bin.dat", []byte{0, 1, 2, 0xff, 0x0d, 0x0a}},
	}
	if got := Frame(files); got != goldenDigest {
		t.Fatalf("golden framing %s", got)
	}
	if Frame([]File{{"ab", nil}}) == Frame([]File{{"a", []byte("b")}}) {
		t.Fatal("framing boundary collision")
	}
}

func TestUnsupportedFormatAndValidate(t *testing.T) {
	if _, err := DigestArchive("package.tar", []byte("x"), DefaultLimits()); RefusalCode(err) != CodeUnsupportedFormat {
		t.Fatalf("want unsupported_format, got %v", err)
	}
	for _, bad := range []string{"", "sha256:" + "A" + goldenDigest[8:], goldenDigest[7:], "sha512:" + goldenDigest[7:], goldenDigest + " "} {
		if Validate(bad) == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	if err := Validate(goldenDigest); err != nil {
		t.Fatal(err)
	}
}

func TestSymlinkRootRefused(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	_ = os.Mkdir(real, 0o755)
	_ = os.WriteFile(filepath.Join(real, "SKILL.md"), []byte("x"), 0o644)
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skip(err)
	}
	if _, err := DigestDirectory(link, DefaultLimits()); RefusalCode(err) != CodeNonRegular {
		t.Fatalf("want non_regular, got %v", err)
	}
}
