package treedigest

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"hash/crc32"
	"io"
	"unicode/utf8"
)

const (
	sigEOCD      = 0x06054b50
	sigEOCD64    = 0x06064b50
	sigEOCD64Loc = 0x07064b50
	sigCentral   = 0x02014b50
	sigLocal     = 0x04034b50

	sIFMT  = 0o170000
	sIFDIR = 0o040000
	sIFREG = 0o100000
)

type zipEntry struct {
	flags         uint16
	method        uint16
	creatorSystem uint8
	crc           uint32
	compSize      uint64
	size          uint64
	offset        uint64
	extAttr       uint32
	name          []byte
}

// readZip is §5.2. The central directory is parsed here (not by archive/zip) because the local header name must be compared with the central
// directory name byte for byte, which needs each entry's local header offset.
func readZip(data []byte, lim Limits) (*Tree, error) {
	entries, err := zipCentralDirectory(data)
	if err != nil {
		return nil, err
	}
	if len(entries) > lim.MaxEntries {
		return nil, refuse(CodeLimitExceeded, "too many archive members")
	}
	// A name flagged UTF-8 that is not UTF-8 refuses the whole archive before anything else (readers refuse it when opening).
	for _, e := range entries {
		if e.flags&0x800 != 0 && !utf8.Valid(e.name) {
			return nil, refuse(CodeInvalidNameEncoding, "zip name flagged UTF-8 is not UTF-8")
		}
	}
	c := &collector{lim: lim}
	for _, e := range entries {
		if e.flags&0x800 == 0 {
			for _, b := range e.name {
				if b >= 0x80 {
					return nil, refuse(CodeInvalidNameEncoding, "non-ASCII name without the UTF-8 flag %q", e.name)
				}
			}
		}
		if e.offset > uint64(len(data)) || uint64(len(data))-e.offset < 30 {
			return nil, refuse(CodeInvalidArchive, "bad local header")
		}
		local := data[e.offset : e.offset+30]
		if binary.LittleEndian.Uint32(local[0:4]) != sigLocal {
			return nil, refuse(CodeInvalidArchive, "bad local header")
		}
		nlen := uint64(binary.LittleEndian.Uint16(local[26:28]))
		xlen := uint64(binary.LittleEndian.Uint16(local[28:30]))
		nameStart := e.offset + 30
		if nameStart+nlen > uint64(len(data)) || !bytes.Equal(data[nameStart:nameStart+nlen], e.name) {
			return nil, refuse(CodeZipNameMismatch, "%q", e.name)
		}
		text := string(e.name)
		if err := c.countEntry(); err != nil {
			return nil, err
		}
		var unixType uint32
		hasUnix := e.creatorSystem == 3 || e.creatorSystem == 19
		if hasUnix {
			unixType = (e.extAttr >> 16) & sIFMT
		}
		dosDir := (e.creatorSystem == 0 || e.creatorSystem == 11 || e.creatorSystem == 14) && e.extAttr&0x10 != 0
		if len(text) > 0 && text[len(text)-1] == '/' {
			if (hasUnix && unixType != 0 && unixType != sIFDIR) || e.size != 0 {
				return nil, refuse(CodeUnsafePath, "directory member with data or a non-directory type %q", text)
			}
			d, err := cleanMemberPath(text, true)
			if err != nil {
				return nil, err
			}
			c.dirs = append(c.dirs, d)
			continue
		}
		if (hasUnix && unixType != 0 && unixType != sIFREG) || dosDir {
			return nil, refuse(CodeNonRegular, "%q", text)
		}
		if e.flags&0x1 != 0 {
			return nil, refuse(CodeZipEncrypted, "%q", text)
		}
		if e.method != 0 && e.method != 8 {
			return nil, refuse(CodeZipUnsupportedMethod, "%q method %d", text, e.method)
		}
		p, err := cleanMemberPath(text, false)
		if err != nil {
			return nil, err
		}
		if e.size > uint64(lim.MaxFileBytes) {
			return nil, refuse(CodeLimitExceeded, "member too large: %q", p)
		}
		if err := c.checkSize(p, int64(e.size)); err != nil {
			return nil, err
		}
		start := nameStart + nlen + xlen
		if start > uint64(len(data)) || e.compSize > uint64(len(data))-start {
			return nil, refuse(CodeInvalidArchive, "truncated member %q", p)
		}
		comp := data[start : start+e.compSize]
		var rd io.Reader = bytes.NewReader(comp)
		if e.method == 8 {
			fr := flate.NewReader(rd)
			defer fr.Close()
			rd = fr
		}
		body, err := io.ReadAll(io.LimitReader(rd, int64(e.size)+1))
		if err != nil {
			return nil, refuse(CodeInvalidArchive, "%q: %v", p, err)
		}
		if uint64(len(body)) != e.size {
			return nil, refuse(CodeInvalidArchive, "size mismatch %q", p)
		}
		if crc32.ChecksumIEEE(body) != e.crc {
			return nil, refuse(CodeInvalidArchive, "CRC mismatch %q", p)
		}
		c.files = append(c.files, File{Path: p, Data: body})
	}
	return finish(c.files, c.dirs, true)
}

// zipCentralDirectory locates the end-of-central-directory record (zip64 aware) and parses every central directory entry in order.
func zipCentralDirectory(data []byte) ([]zipEntry, error) {
	bad := func(why string) error { return refuse(CodeInvalidArchive, "zip: %s", why) }
	if len(data) < 22 {
		return nil, bad("not a zip archive")
	}
	eocd := -1
	lowest := len(data) - 22 - 0xffff
	if lowest < 0 {
		lowest = 0
	}
	for i := len(data) - 22; i >= lowest; i-- {
		if binary.LittleEndian.Uint32(data[i:]) == sigEOCD && i+22+int(binary.LittleEndian.Uint16(data[i+20:])) == len(data) {
			eocd = i
			break
		}
	}
	if eocd < 0 {
		return nil, bad("no end of central directory record")
	}
	count := uint64(binary.LittleEndian.Uint16(data[eocd+10:]))
	cdSize := uint64(binary.LittleEndian.Uint32(data[eocd+12:]))
	cdOff := uint64(binary.LittleEndian.Uint32(data[eocd+16:]))
	if count == 0xffff || cdSize == 0xffffffff || cdOff == 0xffffffff {
		loc := eocd - 20
		if loc < 0 || binary.LittleEndian.Uint32(data[loc:]) != sigEOCD64Loc {
			return nil, bad("zip64 locator missing")
		}
		off := binary.LittleEndian.Uint64(data[loc+8:])
		if off > uint64(len(data)) || uint64(len(data))-off < 56 || binary.LittleEndian.Uint32(data[off:]) != sigEOCD64 {
			return nil, bad("bad zip64 end record")
		}
		count = binary.LittleEndian.Uint64(data[off+32:])
		cdSize = binary.LittleEndian.Uint64(data[off+40:])
		cdOff = binary.LittleEndian.Uint64(data[off+48:])
	}
	if cdOff > uint64(len(data)) || cdSize > uint64(len(data))-cdOff {
		return nil, bad("central directory out of range")
	}
	cd := data[cdOff : cdOff+cdSize]
	var out []zipEntry
	pos := 0
	for i := uint64(0); i < count; i++ {
		if len(cd)-pos < 46 || binary.LittleEndian.Uint32(cd[pos:]) != sigCentral {
			return nil, bad("bad central directory entry")
		}
		h := cd[pos:]
		e := zipEntry{
			creatorSystem: h[5],
			flags:         binary.LittleEndian.Uint16(h[8:]),
			method:        binary.LittleEndian.Uint16(h[10:]),
			crc:           binary.LittleEndian.Uint32(h[16:]),
			compSize:      uint64(binary.LittleEndian.Uint32(h[20:])),
			size:          uint64(binary.LittleEndian.Uint32(h[24:])),
			extAttr:       binary.LittleEndian.Uint32(h[38:]),
			offset:        uint64(binary.LittleEndian.Uint32(h[42:])),
		}
		nlen := int(binary.LittleEndian.Uint16(h[28:]))
		xlen := int(binary.LittleEndian.Uint16(h[30:]))
		clen := int(binary.LittleEndian.Uint16(h[32:]))
		if len(h) < 46+nlen+xlen+clen {
			return nil, bad("truncated central directory entry")
		}
		e.name = append([]byte{}, h[46:46+nlen]...)
		extra := h[46+nlen : 46+nlen+xlen]
		if e.size == 0xffffffff || e.compSize == 0xffffffff || e.offset == 0xffffffff {
			if err := applyZip64Extra(&e, extra); err != nil {
				return nil, err
			}
		}
		out = append(out, e)
		pos += 46 + nlen + xlen + clen
	}
	return out, nil
}

func applyZip64Extra(e *zipEntry, extra []byte) error {
	for len(extra) >= 4 {
		id := binary.LittleEndian.Uint16(extra)
		sz := int(binary.LittleEndian.Uint16(extra[2:]))
		if len(extra) < 4+sz {
			break
		}
		if id == 0x0001 {
			f := extra[4 : 4+sz]
			next := func() (uint64, bool) {
				if len(f) < 8 {
					return 0, false
				}
				v := binary.LittleEndian.Uint64(f)
				f = f[8:]
				return v, true
			}
			ok := true
			if e.size == 0xffffffff {
				e.size, ok = next()
			}
			if ok && e.compSize == 0xffffffff {
				e.compSize, ok = next()
			}
			if ok && e.offset == 0xffffffff {
				e.offset, ok = next()
			}
			if !ok {
				return refuse(CodeInvalidArchive, "zip: bad zip64 extra field")
			}
			return nil
		}
		extra = extra[4+sz:]
	}
	return refuse(CodeInvalidArchive, "zip: zip64 extra field missing")
}
