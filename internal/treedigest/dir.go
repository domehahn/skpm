package treedigest

import (
	"io"
	"os"
	"path/filepath"
	"unicode/utf8"
)

// DigestDirectory is §5.3: the tree digest of an unpacked tree on disk. The root must be a real directory (not a symlink); a symlink or any
// other non-regular entry anywhere refuses the tree (it is never followed or skipped). The packaging-root rule does not apply. Every file is
// digested, dotfiles included: nothing is excluded by name, so a tool must keep its own state outside the tree.
func DigestDirectory(root string, lim Limits) (string, error) {
	files, err := ReadDirectory(root, lim)
	if err != nil {
		return "", err
	}
	return files.Digest, nil
}

// ReadDirectory validates a directory tree and returns its files and digest.
func ReadDirectory(root string, lim Limits) (*Tree, error) {
	st, err := os.Lstat(root)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, refuse(CodeNonRegular, "root is not a directory (or is a symlink)")
	}
	c := &collector{lim: lim}
	if err := walkDir(c, root, ""); err != nil {
		return nil, err
	}
	return finish(c.files, c.dirs, false)
}

func walkDir(c *collector, dir, rel string) error {
	entries, err := os.ReadDir(dir) // sorted by name (bytewise)
	if err != nil {
		return err
	}
	for _, ent := range entries {
		name := ent.Name()
		if !utf8.ValidString(name) {
			return refuse(CodeInvalidNameEncoding, "%q", name)
		}
		relpath := name
		if rel != "" {
			relpath = rel + "/" + name
		}
		if _, err := cleanMemberPath(relpath, false); err != nil {
			return err
		}
		full := filepath.Join(dir, name)
		est, err := os.Lstat(full)
		if err != nil {
			return err
		}
		if err := c.countEntry(); err != nil {
			return err
		}
		switch {
		case est.IsDir():
			c.dirs = append(c.dirs, relpath)
			if err := walkDir(c, full, relpath); err != nil {
				return err
			}
		case est.Mode().IsRegular():
			if err := c.checkSize(relpath, est.Size()); err != nil {
				return err
			}
			body, err := readRegularNoFollow(full, relpath, c.lim.MaxFileBytes)
			if err != nil {
				return err
			}
			c.files = append(c.files, File{Path: relpath, Data: body})
		default:
			return refuse(CodeNonRegular, "%q", relpath)
		}
	}
	return nil
}

func readRegularNoFollow(full, rel string, max int64) ([]byte, error) {
	f, err := os.OpenFile(full, os.O_RDONLY|oNoFollow, 0)
	if err != nil {
		return nil, refuse(CodeNonRegular, "%q: %v", rel, err)
	}
	defer f.Close()
	fst, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fst.Mode().IsRegular() {
		return nil, refuse(CodeNonRegular, "%q", rel)
	}
	body, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > max {
		return nil, refuse(CodeLimitExceeded, "%q", rel)
	}
	return body, nil
}
