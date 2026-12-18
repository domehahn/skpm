// Package treedigest implements the skill tree digest of skillspec docs/tree-digest.md (normative, version 1).
//
// The tree digest identifies the UNPACKED content of a skill package, whatever archive it came in: skil signs it as subject.tree_digest,
// skgate admits it as the decision artifact_digest, skrun recomputes it over the directory it runs and skwatch over the directory it watches.
// skpm computes it over the archive before anything is written and again over the installed directory, and refuses to install on any mismatch.
//
// Per decision D1 the chain shares a specification and test vectors, not code. This package is skpm's own implementation; it pins
// testdata/treedigest/tree-digest.json (copied from skillspec) and must pass every vector.
package treedigest

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// Refusal codes (docs/tree-digest.md §7).
const (
	CodeInvalidArchive       = "invalid_archive"
	CodeUnsupportedFormat    = "unsupported_format"
	CodeNonRegular           = "non_regular"
	CodeUnsafePath           = "unsafe_path"
	CodeInvalidNameEncoding  = "invalid_name_encoding"
	CodeCollision            = "collision"
	CodeFileDirConflict      = "file_dir_conflict"
	CodeEmptyTree            = "empty_tree"
	CodeLimitExceeded        = "limit_exceeded"
	CodePaxGlobalHeader      = "pax_global_header"
	CodeZipNameMismatch      = "zip_name_mismatch"
	CodeZipEncrypted         = "zip_encrypted"
	CodeZipUnsupportedMethod = "zip_unsupported_method"
)

// RefusedError means the input does not denote a tree. It is never a partial result.
type RefusedError struct {
	Code   string
	Detail string
}

func (e *RefusedError) Error() string {
	if e.Detail == "" {
		return "tree digest refused: " + e.Code
	}
	return "tree digest refused: " + e.Code + ": " + e.Detail
}

func refuse(code, format string, args ...any) error {
	return &RefusedError{Code: code, Detail: fmt.Sprintf(format, args...)}
}

// RefusalCode returns the refusal code of err, or "" if err is not a refusal.
func RefusalCode(err error) string {
	var r *RefusedError
	if errors.As(err, &r) {
		return r.Code
	}
	return ""
}

// Limits are policy (§6). Exceeding one refuses the input; nothing is ever truncated or skipped.
type Limits struct {
	MaxArchiveBytes int64
	MaxFileBytes    int64
	MaxTotalBytes   int64
	MaxEntries      int
	MaxHeaderBytes  int64
}

// DefaultLimits are the skil/skrun defaults.
func DefaultLimits() Limits {
	return Limits{MaxArchiveBytes: 100 << 20, MaxFileBytes: 4 << 20, MaxTotalBytes: 100 << 20, MaxEntries: 10000, MaxHeaderBytes: 1 << 20}
}

// File is one regular file of a tree: its cleaned relative slash path and its bytes.
type File struct {
	Path string
	Data []byte
}

// Tree is the validated, packaging-root-stripped content of an archive.
type Tree struct {
	Files  []File
	Digest string
}

var digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Validate checks the §3 string form ("sha256:" + 64 lowercase hex). Nothing is normalized.
func Validate(d string) error {
	if !digestRE.MatchString(d) {
		return fmt.Errorf("tree digest %q is not of the form sha256:<64 lowercase hex>", d)
	}
	return nil
}

// Frame is §2: sha256 over the files sorted bytewise by path, each framed "path\0<path>\0" + bytes + "\0end\0".
func Frame(files []File) string {
	sorted := make([]File, len(files))
	copy(sorted, files)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path }) // Go string order is bytewise
	h := sha256.New()
	for _, f := range sorted {
		h.Write([]byte("path\x00"))
		h.Write([]byte(f.Path))
		h.Write([]byte{0})
		h.Write(f.Data)
		h.Write([]byte("\x00end\x00"))
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// CollisionKey is §4.4: simple_lowercase(NFC(path)). Go's strings.ToLower applies the simple per-rune mapping (U+0130 -> U+0069).
func CollisionKey(p string) string {
	return strings.ToLower(norm.NFC.String(p))
}

func isControl(r rune) bool { return r < 0x20 || (r >= 0x7f && r <= 0x9f) }

// cleanMemberPath is §4.2. It returns the cleaned relative slash path ("" only for a directory member naming the root).
func cleanMemberPath(name string, directory bool) (string, error) {
	if !utf8.ValidString(name) {
		return "", refuse(CodeInvalidNameEncoding, "%q", name)
	}
	for _, r := range name {
		if isControl(r) {
			return "", refuse(CodeUnsafePath, "control character in %q", name)
		}
	}
	if strings.ContainsRune(name, '\\') {
		return "", refuse(CodeUnsafePath, "backslash in %q", name)
	}
	if strings.HasPrefix(name, "/") {
		return "", refuse(CodeUnsafePath, "absolute path %q", name)
	}
	if len(name) >= 2 && name[1] == ':' && (name[0] >= 'a' && name[0] <= 'z' || name[0] >= 'A' && name[0] <= 'Z') {
		return "", refuse(CodeUnsafePath, "drive-letter path %q", name)
	}
	if !directory && strings.HasSuffix(name, "/") {
		return "", refuse(CodeUnsafePath, "regular member with a trailing slash %q", name)
	}
	var segs []string
	for _, s := range strings.Split(name, "/") {
		switch s {
		case "", ".":
			continue
		case "..":
			return "", refuse(CodeUnsafePath, "'..' segment in %q", name)
		}
		segs = append(segs, s)
	}
	if len(segs) == 0 && !directory {
		return "", refuse(CodeUnsafePath, "empty path %q", name)
	}
	return strings.Join(segs, "/"), nil
}

type collector struct {
	lim     Limits
	files   []File
	dirs    []string
	total   int64
	entries int
}

func (c *collector) countEntry() error {
	c.entries++
	if c.entries > c.lim.MaxEntries {
		return refuse(CodeLimitExceeded, "too many archive members")
	}
	return nil
}

func (c *collector) checkSize(p string, size int64) error {
	if size < 0 || size > c.lim.MaxFileBytes {
		return refuse(CodeLimitExceeded, "member too large: %q", p)
	}
	c.total += size
	if c.total > c.lim.MaxTotalBytes {
		return refuse(CodeLimitExceeded, "total size")
	}
	return nil
}

// finish applies §4.4–§4.6 and §2.
func finish(files []File, dirs []string, stripRoot bool) (*Tree, error) {
	if len(files) == 0 {
		return nil, refuse(CodeEmptyTree, "no regular file")
	}
	keys := make(map[string]string, len(files))
	for _, f := range files {
		k := CollisionKey(f.Path)
		if prev, ok := keys[k]; ok {
			return nil, refuse(CodeCollision, "%q and %q", prev, f.Path)
		}
		keys[k] = f.Path
	}
	for _, f := range files {
		parts := strings.Split(f.Path, "/")
		for i := 1; i < len(parts); i++ {
			if prev, ok := keys[CollisionKey(strings.Join(parts[:i], "/"))]; ok {
				return nil, refuse(CodeFileDirConflict, "%q is a file and a directory of %q", prev, f.Path)
			}
		}
	}
	for _, d := range dirs {
		if d == "" {
			continue
		}
		if _, ok := keys[CollisionKey(d)]; ok {
			return nil, refuse(CodeFileDirConflict, "%q is a directory member and a file", d)
		}
	}
	if stripRoot {
		files = stripPackagingRoot(files)
	}
	return &Tree{Files: files, Digest: Frame(files)}, nil
}

// stripPackagingRoot is §4.6: one shared top-level directory P is removed when every file lies below it and P/SKILL.md (exact case) exists.
func stripPackagingRoot(files []File) []File {
	root := ""
	for i, f := range files {
		j := strings.IndexByte(f.Path, '/')
		if j < 0 {
			return files
		}
		if i == 0 {
			root = f.Path[:j]
		} else if f.Path[:j] != root {
			return files
		}
	}
	found := false
	for _, f := range files {
		if f.Path == root+"/SKILL.md" {
			found = true
			break
		}
	}
	if !found {
		return files
	}
	out := make([]File, len(files))
	for i, f := range files {
		out[i] = File{Path: f.Path[len(root)+1:], Data: f.Data}
	}
	return out
}

// Form is an archive input form (§5).
type Form string

const (
	FormTGZ Form = "tgz"
	FormZip Form = "zip"
)

// FormFromName chooses the form from a file name suffix, case-insensitively. It never sniffs content.
func FormFromName(name string) (Form, error) {
	l := strings.ToLower(name)
	switch {
	case strings.HasSuffix(l, ".tgz"), strings.HasSuffix(l, ".tar.gz"):
		return FormTGZ, nil
	case strings.HasSuffix(l, ".zip"):
		return FormZip, nil
	}
	return "", refuse(CodeUnsupportedFormat, "%q", name)
}

// ReadArchive validates an archive of the given form and returns its tree (§4, §5). Nothing is written anywhere.
func ReadArchive(form Form, data []byte, lim Limits) (*Tree, error) {
	if int64(len(data)) > lim.MaxArchiveBytes {
		return nil, refuse(CodeLimitExceeded, "archive size")
	}
	switch form {
	case FormTGZ:
		return readTGZ(data, lim)
	case FormZip:
		return readZip(data, lim)
	}
	return nil, refuse(CodeUnsupportedFormat, "form %q", form)
}

// DigestArchive is the tree digest of an archive named name (its suffix selects the form).
func DigestArchive(name string, data []byte, lim Limits) (string, error) {
	form, err := FormFromName(name)
	if err != nil {
		return "", err
	}
	t, err := ReadArchive(form, data, lim)
	if err != nil {
		return "", err
	}
	return t.Digest, nil
}

// DigestFile reads an archive from disk and returns its tree digest.
func DigestFile(path string, lim Limits) (string, error) {
	form, err := FormFromName(path)
	if err != nil {
		return "", err
	}
	st, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if st.Size() > lim.MaxArchiveBytes {
		return "", refuse(CodeLimitExceeded, "archive size")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	t, err := ReadArchive(form, data, lim)
	if err != nil {
		return "", err
	}
	return t.Digest, nil
}
