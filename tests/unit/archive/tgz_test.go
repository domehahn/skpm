package archive_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"

	"github.com/domehahn/skpm/v2/internal/archive"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type tentry struct {
	name, body string
	typ        byte
	link       string
}

func writeTgz(t *testing.T, entries ...tentry) string {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		h := &tar.Header{Name: e.name, Typeflag: typ, Mode: 0o644, Linkname: e.link}
		if typ == tar.TypeReg {
			h.Size = int64(len(e.body))
		}
		require.NoError(t, tw.WriteHeader(h))
		if typ == tar.TypeReg {
			_, _ = tw.Write([]byte(e.body))
		}
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	p := filepath.Join(t.TempDir(), "pkg.tgz")
	require.NoError(t, os.WriteFile(p, buf.Bytes(), 0o600))
	return p
}

func TestExtractUnpacksTgzPackages(t *testing.T) {
	p := writeTgz(t, tentry{name: "SKILL.md", body: "# hi"}, tentry{name: "sub/", typ: tar.TypeDir}, tentry{name: "sub/a.txt", body: "a"})
	dest := filepath.Join(t.TempDir(), "out")
	require.NoError(t, archive.Extract(p, dest, ""))
	b, err := os.ReadFile(filepath.Join(dest, "sub", "a.txt"))
	require.NoError(t, err)
	assert.Equal(t, "a", string(b))
}

func TestExtractTgzRefusesHostileEntries(t *testing.T) {
	for name, entries := range map[string][]tentry{
		"traversal":      {{name: "../evil", body: "x"}},
		"absolute":       {{name: "/etc/evil", body: "x"}},
		"symlink":        {{name: "l", typ: tar.TypeSymlink, link: "/etc/passwd"}},
		"hardlink":       {{name: "l", typ: tar.TypeLink, link: "SKILL.md"}},
		"fifo":           {{name: "f", typ: tar.TypeFifo}},
		"case collision": {{name: "A.md", body: "1"}, {name: "a.md", body: "2"}},
	} {
		p := writeTgz(t, entries...)
		dest := filepath.Join(t.TempDir(), "out")
		assert.Error(t, archive.Extract(p, dest, ""), name)
		if name == "traversal" {
			_, err := os.Stat(filepath.Join(filepath.Dir(dest), "evil"))
			assert.True(t, os.IsNotExist(err))
		}
	}
}
