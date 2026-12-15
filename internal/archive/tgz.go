package archive

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// isGzip reports whether the file starts with the gzip magic. skil builds packages as deterministic .tgz and SkillForge serves exactly those
// bytes, so the installer must unpack them with the same hardening as ZIP archives.
func isGzip(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	var magic [2]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return false
	}
	return magic[0] == 0x1f && magic[1] == 0x8b
}

// ExtractTarGz extracts a .tgz into destDir with the guarantees ExtractReader gives for ZIP: every entry name is contained (SafeJoin),
// only regular files and directories are accepted (links, devices, FIFOs are refused), case collisions are refused, and entry count, per-file and
// total size are bounded (also against forged headers, by counting the bytes actually read). prefix is stripped like in ExtractReader.
func ExtractTarGz(tgzPath, destDir, prefix string) error {
	f, err := os.Open(tgzPath)
	if err != nil {
		return err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("archive: not a gzip stream: %w", err)
	}
	defer zr.Close()
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return fmt.Errorf("archive: create destination: %w", err)
	}
	tr := tar.NewReader(zr)
	seen := map[string]string{}
	var entries int
	var total int64
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("archive: %w", err)
		}
		entries++
		if entries > MaxEntries {
			return fmt.Errorf("archive: more than %d entries", MaxEntries)
		}
		name := hdr.Name
		if prefix != "" {
			if !strings.HasPrefix(name, prefix) {
				continue
			}
			name = strings.TrimPrefix(name, prefix)
		}
		if name == "" || name == "./" {
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeReg, tar.TypeDir:
		case tar.TypeXGlobalHeader:
			continue
		default:
			return fmt.Errorf("archive: refusing non-regular entry type %q for %q", hdr.Typeflag, hdr.Name)
		}
		outPath, err := SafeJoin(destDir, strings.TrimPrefix(name, "./"))
		if err != nil {
			return err
		}
		lower := strings.ToLower(filepath.Clean(outPath))
		if existing, ok := seen[lower]; ok && existing != outPath {
			return fmt.Errorf("archive: refusing case collision between %q and %q", existing, outPath)
		}
		seen[lower] = outPath
		if hdr.Typeflag == tar.TypeDir {
			if err := os.MkdirAll(outPath, 0o755); err != nil {
				return err
			}
			continue
		}
		if hdr.Size > MaxEntrySizeBytes {
			return fmt.Errorf("archive: entry %q (%d bytes) exceeds the %d byte per-file limit", hdr.Name, hdr.Size, MaxEntrySizeBytes)
		}
		if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
			return err
		}
		out, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			return err
		}
		n, cerr := io.Copy(out, io.LimitReader(tr, MaxEntrySizeBytes+1))
		if clerr := out.Close(); cerr == nil {
			cerr = clerr
		}
		if cerr != nil {
			return cerr
		}
		if n > MaxEntrySizeBytes {
			return fmt.Errorf("archive: entry %q exceeded the per-file limit during extraction", hdr.Name)
		}
		total += n
		if total > MaxTotalSizeBytes {
			return fmt.Errorf("archive: total uncompressed size exceeds the %d byte limit", MaxTotalSizeBytes)
		}
	}
}
