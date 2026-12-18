package treedigest

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"strconv"
	"unicode/utf8"
)

// readTGZ is §5.1. It parses tar headers itself (not archive/tar) so that every rule of the spec is applied exactly: checksum (unsigned or
// signed), the end-of-archive rule, ustar prefix only for POSIX magic, pax path/size, GNU long names, and the typeflag table.
func readTGZ(data []byte, lim Limits) (*Tree, error) {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, refuse(CodeInvalidArchive, "gzip: %v", err)
	}
	gz.Multistream(true)
	c := &collector{lim: lim}
	var pendingName []byte
	var pendingSize *int64
	zero := make([]byte, 512)

	readExact := func(n int64, what string) ([]byte, error) {
		buf := make([]byte, n)
		if _, err := io.ReadFull(gz, buf); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, refuse(CodeInvalidArchive, "truncated %s", what)
			}
			return nil, refuse(CodeInvalidArchive, "gzip: %v", err)
		}
		return buf, nil
	}
	skipPadding := func(size int64) error {
		pad := (512 - size%512) % 512
		if pad == 0 {
			return nil
		}
		// A short padding read is tolerated (the member data itself was complete); a corrupt stream is not.
		_, err := io.ReadFull(gz, make([]byte, pad))
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return refuse(CodeInvalidArchive, "gzip: %v", err)
		}
		return nil
	}

	for {
		hdr := make([]byte, 512)
		n, err := io.ReadFull(gz, hdr)
		if err != nil {
			if errors.Is(err, io.EOF) && n == 0 {
				break // end of stream at a block boundary: tolerated like a missing end-of-archive marker
			}
			if errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, refuse(CodeInvalidArchive, "truncated tar header")
			}
			return nil, refuse(CodeInvalidArchive, "gzip: %v", err)
		}
		if bytes.Equal(hdr, zero) {
			next := make([]byte, 512)
			m, err := io.ReadFull(gz, next)
			if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, refuse(CodeInvalidArchive, "gzip: %v", err)
			}
			if m > 0 && !bytes.Equal(next[:m], zero[:m]) {
				return nil, refuse(CodeInvalidArchive, "zero block followed by a non-zero block")
			}
			break // end-of-archive; nothing after it is read
		}
		want, err := octal(hdr[148:156], "checksum")
		if err != nil {
			return nil, err
		}
		var unsigned, signed int64 = 8 * 32, 8 * 32
		for i, b := range hdr {
			if i >= 148 && i < 156 {
				continue
			}
			unsigned += int64(b)
			signed += int64(int8(b))
		}
		if want != unsigned && want != signed {
			return nil, refuse(CodeInvalidArchive, "tar header checksum mismatch")
		}
		typeflag := hdr[156]
		size, err := octal(hdr[124:136], "size")
		if err != nil {
			return nil, err
		}
		name := nts(hdr[0:100])
		if bytes.Equal(hdr[257:263], []byte("ustar\x00")) {
			if prefix := nts(hdr[345:500]); len(prefix) > 0 {
				name = append(append(append([]byte{}, prefix...), '/'), name...)
			}
		}
		if typeflag == 'x' || typeflag == 'L' {
			if size > lim.MaxHeaderBytes {
				return nil, refuse(CodeLimitExceeded, "extended header too large")
			}
			if size < 0 {
				return nil, refuse(CodeInvalidArchive, "negative extended header size")
			}
			body, err := readExact(size, "extended header")
			if err != nil {
				return nil, err
			}
			if err := skipPadding(size); err != nil {
				return nil, err
			}
			if typeflag == 'L' {
				pendingName = nts(body)
				continue
			}
			rec, err := parsePax(body)
			if err != nil {
				return nil, err
			}
			if v, ok := rec["path"]; ok {
				pendingName = []byte(v)
			}
			if v, ok := rec["size"]; ok {
				s, err := strconv.ParseInt(v, 10, 64)
				if err != nil {
					return nil, refuse(CodeInvalidArchive, "bad pax size")
				}
				pendingSize = &s
			}
			continue
		}
		if typeflag == 'g' {
			return nil, refuse(CodePaxGlobalHeader, "pax global header")
		}
		if pendingName != nil {
			name, pendingName = pendingName, nil
		}
		if pendingSize != nil {
			size, pendingSize = *pendingSize, nil
		}
		if !utf8.Valid(name) {
			return nil, refuse(CodeInvalidNameEncoding, "%q", name)
		}
		text := string(name)
		if typeflag == 0 && len(text) > 0 && text[len(text)-1] == '/' {
			typeflag = '5'
		}
		if typeflag == '5' {
			if err := c.countEntry(); err != nil {
				return nil, err
			}
			if size != 0 {
				return nil, refuse(CodeUnsafePath, "directory member with data %q", text)
			}
			d, err := cleanMemberPath(text, true)
			if err != nil {
				return nil, err
			}
			c.dirs = append(c.dirs, d)
			continue
		}
		if typeflag != '0' && typeflag != 0 {
			return nil, refuse(CodeNonRegular, "type %q member %q", typeflag, text)
		}
		if err := c.countEntry(); err != nil {
			return nil, err
		}
		p, err := cleanMemberPath(text, false)
		if err != nil {
			return nil, err
		}
		if err := c.checkSize(p, size); err != nil {
			return nil, err
		}
		body, err := readExact(size, "member "+strconv.Quote(p))
		if err != nil {
			return nil, err
		}
		if err := skipPadding(size); err != nil {
			return nil, err
		}
		c.files = append(c.files, File{Path: p, Data: body})
	}
	if pendingName != nil || pendingSize != nil {
		return nil, refuse(CodeInvalidArchive, "extended header without a member")
	}
	return finish(c.files, c.dirs, true)
}

func nts(b []byte) []byte {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return append([]byte{}, b...)
}

// octal parses a tar numeric field: base-256 (GNU/star) when the high bit is set, else NUL-terminated, space-trimmed octal ("" is 0).
func octal(field []byte, what string) (int64, error) {
	if len(field) > 0 && field[0]&0x80 != 0 {
		if field[0]&0x40 != 0 {
			return 0, refuse(CodeInvalidArchive, "negative %s", what)
		}
		v := int64(field[0] & 0x3f)
		for _, b := range field[1:] {
			if v > (1<<55)-1 {
				return 0, refuse(CodeInvalidArchive, "%s field overflows", what)
			}
			v = v<<8 | int64(b)
		}
		return v, nil
	}
	s := field
	if i := bytes.IndexByte(s, 0); i >= 0 {
		s = s[:i]
	}
	s = bytes.Trim(s, " ")
	if len(s) == 0 {
		return 0, nil
	}
	v, err := strconv.ParseInt(string(s), 8, 64)
	if err != nil {
		return 0, refuse(CodeInvalidArchive, "bad %s field", what)
	}
	return v, nil
}

// parsePax parses pax extended header records "<len> <key>=<value>\n".
func parsePax(data []byte) (map[string]string, error) {
	out := map[string]string{}
	pos := 0
	for pos < len(data) {
		sp := bytes.IndexByte(data[pos:], ' ')
		if sp < 0 {
			return nil, refuse(CodeInvalidArchive, "malformed pax record")
		}
		sp += pos
		length, err := strconv.Atoi(string(data[pos:sp]))
		if err != nil || length <= sp-pos+1 || pos+length > len(data) {
			return nil, refuse(CodeInvalidArchive, "malformed pax record")
		}
		rec := data[pos : pos+length]
		kv := rec[sp-pos+1:]
		if rec[len(rec)-1] != '\n' {
			return nil, refuse(CodeInvalidArchive, "malformed pax record")
		}
		kv = kv[:len(kv)-1]
		eq := bytes.IndexByte(kv, '=')
		if eq < 0 {
			return nil, refuse(CodeInvalidArchive, "malformed pax record")
		}
		out[string(kv[:eq])] = string(kv[eq+1:])
		pos += length
	}
	return out, nil
}
