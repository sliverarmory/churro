package churro

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

const maxDLLSize = 256 << 20
const maxImageSize = 512 << 20

type directory struct{ rva, size uint32 }
type section struct{ rva, size, raw, rawSize, flags uint32 }
type peImage struct {
	data                      []byte
	arch                      string
	imageSize, headers, entry uint32
	base                      uint64
	ptrSize                   uint32
	dirs                      [16]directory
	sections                  []section
}

func u16(b []byte) uint16               { return binary.LittleEndian.Uint16(b) }
func u32(b []byte) uint32               { return binary.LittleEndian.Uint32(b) }
func fits(off, size, limit uint64) bool { return off <= limit && size <= limit-off }
func powerOfTwo(n uint32) bool          { return n != 0 && n&(n-1) == 0 }

func parseDLL(data []byte) (*peImage, error) {
	bad := func(why string) (*peImage, error) { return nil, fmt.Errorf("invalid DLL: %s", why) }
	if len(data) < 64 || len(data) > maxDLLSize || string(data[:2]) != "MZ" {
		return bad("expected an MZ image between 64 bytes and 256 MiB")
	}
	nt := uint64(u32(data[60:]))
	if nt < 64 || !fits(nt, 24, uint64(len(data))) || string(data[nt:nt+4]) != "PE\x00\x00" {
		return bad("missing PE signature")
	}
	fh := data[nt+4 : nt+24]
	characteristics := u16(fh[18:])
	if characteristics&0x2000 == 0 || characteristics&2 == 0 {
		return bad("only native executable DLL images are supported")
	}
	p := &peImage{data: data}
	switch u16(fh) {
	case 0x14c:
		p.arch, p.ptrSize = "386", 4
	case 0x8664:
		p.arch, p.ptrSize = "amd64", 8
	case 0xaa64:
		p.arch, p.ptrSize = "arm64", 8
	default:
		return bad("machine must be 386, amd64, or arm64 (ARM64EC is unsupported)")
	}
	nsections, optSize := uint64(u16(fh[2:])), uint64(u16(fh[16:]))
	opt := nt + 24
	dirOffset, magic := uint64(96), uint16(0x10b)
	if p.ptrSize == 8 {
		dirOffset, magic = 112, 0x20b
	}
	if nsections == 0 || nsections > 96 || optSize < dirOffset || !fits(opt, optSize+nsections*40, uint64(len(data))) {
		return bad("truncated optional header or invalid section count")
	}
	oh := data[opt : opt+optSize]
	if u16(oh) != magic {
		return bad("PE optional-header bitness does not match machine")
	}
	if p.ptrSize == 4 {
		p.base = uint64(u32(oh[28:]))
	} else {
		p.base = binary.LittleEndian.Uint64(oh[24:])
	}
	p.entry, p.imageSize, p.headers = u32(oh[16:]), u32(oh[56:]), u32(oh[60:])
	sectionAlign, fileAlign := u32(oh[32:]), u32(oh[36:])
	if !powerOfTwo(fileAlign) || fileAlign < 512 || fileAlign > 65536 || !powerOfTwo(sectionAlign) || sectionAlign < 4096 || sectionAlign < fileAlign {
		return bad("unsupported section/file alignment (sections require at least 4096-byte alignment)")
	}
	if p.imageSize == 0 || p.imageSize > maxImageSize || p.imageSize%sectionAlign != 0 || p.headers == 0 || p.headers%fileAlign != 0 || uint64(p.headers) > uint64(len(data)) || p.headers > p.imageSize || uint64(p.headers) < opt+optSize+nsections*40 {
		return bad("invalid image or header size")
	}
	if p.base%65536 != 0 || p.base > ^uint64(0)-uint64(p.imageSize) || (p.ptrSize == 4 && p.base+uint64(p.imageSize) > 1<<32) {
		return bad("invalid preferred image base")
	}
	ndirs := uint64(u32(oh[dirOffset-4:]))
	if ndirs > 16 || dirOffset+ndirs*8 > optSize {
		return bad("invalid data-directory count")
	}
	for i := uint64(0); i < ndirs; i++ {
		d := oh[dirOffset+i*8:]
		p.dirs[i] = directory{u32(d), u32(d[4:])}
	}
	var previousEnd uint64 = uint64(p.headers)
	for i := uint64(0); i < nsections; i++ {
		h := data[opt+optSize+i*40:]
		s := section{rva: u32(h[12:]), size: u32(h[8:]), raw: u32(h[20:]), rawSize: u32(h[16:]), flags: u32(h[36:])}
		if s.size < s.rawSize {
			s.size = s.rawSize
		}
		if s.rva%sectionAlign != 0 || uint64(s.rva) < previousEnd || !fits(uint64(s.rva), uint64(s.size), uint64(p.imageSize)) {
			return bad("overlapping, misaligned, or out-of-bounds section")
		}
		if s.rawSize != 0 && (s.raw%fileAlign != 0 || s.rawSize%fileAlign != 0 || s.raw < p.headers || !fits(uint64(s.raw), uint64(s.rawSize), uint64(len(data)))) {
			return bad("invalid section raw data")
		}
		for _, prior := range p.sections {
			if s.rawSize != 0 && prior.rawSize != 0 && uint64(s.raw) < uint64(prior.raw)+uint64(prior.rawSize) && uint64(prior.raw) < uint64(s.raw)+uint64(s.rawSize) {
				return bad("overlapping section raw data")
			}
		}
		previousEnd = uint64(s.rva) + uint64(s.size)
		p.sections = append(p.sections, s)
	}
	for i, d := range p.dirs {
		if d.size == 0 && d.rva == 0 {
			continue
		}
		// IMAGE_DIRECTORY_ENTRY_GLOBALPTR is allowed to have a zero size.
		if d.rva == 0 || (d.size == 0 && i != 8) {
			return bad("incomplete data directory")
		}
		if i == 4 { // The certificate directory uses file offsets, not RVAs.
			if d.rva%8 != 0 || !fits(uint64(d.rva), uint64(d.size), uint64(len(data))) {
				return bad("invalid certificate directory")
			}
		} else if !fits(uint64(d.rva), uint64(d.size), uint64(p.imageSize)) {
			return bad("data directory outside image")
		}
	}
	if p.dirs[14].rva != 0 {
		return bad("managed (.NET) DLLs are unsupported")
	}
	if p.dirs[13].rva != 0 {
		return bad("delay-load imports are unsupported; use ordinary imports")
	}
	if p.entry != 0 && !p.executable(p.entry) {
		return bad("DllMain entry is outside executable sections")
	}
	if err := p.validateRelocations(characteristics&1 != 0); err != nil {
		return nil, err
	}
	if err := p.validateImports(); err != nil {
		return nil, err
	}
	if err := p.validateTLS(); err != nil {
		return nil, err
	}
	if err := p.validateUnwind(); err != nil {
		return nil, err
	}
	return p, nil
}

// raw returns only file-backed bytes. Zero-filled virtual tails cannot contain
// tables, strings, or code required before the image has been initialized.
func (p *peImage) raw(rva, size uint32) ([]byte, error) {
	if rva < p.headers && fits(uint64(rva), uint64(size), uint64(p.headers)) {
		return p.data[rva : uint64(rva)+uint64(size)], nil
	}
	for _, s := range p.sections {
		if rva >= s.rva && fits(uint64(rva-s.rva), uint64(size), uint64(s.rawSize)) {
			off := uint64(s.raw) + uint64(rva-s.rva)
			return p.data[off : off+uint64(size)], nil
		}
	}
	return nil, fmt.Errorf("invalid DLL: RVA %#x (%d bytes) is not file-backed", rva, size)
}

func (p *peImage) cstring(rva uint32) (string, error) {
	for n := uint32(0); n < 4096; n++ {
		if uint64(rva)+uint64(n) > uint64(^uint32(0)) {
			break
		}
		b, err := p.raw(rva+n, 1)
		if err != nil {
			return "", err
		}
		if b[0] == 0 {
			b, err := p.raw(rva, n)
			return string(b), err
		}
	}
	return "", fmt.Errorf("invalid DLL: unterminated string at RVA %#x", rva)
}

func (p *peImage) executable(rva uint32) bool {
	for _, s := range p.sections {
		if s.flags&0x20000000 != 0 && rva >= s.rva && rva-s.rva < s.rawSize {
			return true
		}
	}
	return false
}

func (p *peImage) readable(rva, size uint32) bool {
	if fits(uint64(rva), uint64(size), uint64(p.headers)) {
		return true
	}
	for _, s := range p.sections {
		// Writable sections are mapped PAGE_READWRITE, regardless of MEM_READ.
		if s.flags&0xc0000000 != 0 && rva >= s.rva && fits(uint64(rva-s.rva), uint64(size), uint64(s.size)) {
			return true
		}
	}
	return false
}

func (p *peImage) validateUnwind() error {
	d := p.dirs[3]
	if d.rva == 0 || p.ptrSize == 4 {
		return nil
	}
	recordSize := uint32(12)
	if p.arch == "arm64" {
		recordSize = 8
	}
	if d.size%recordSize != 0 || !p.readable(d.rva, d.size) {
		return fmt.Errorf("invalid DLL: exception table must be readable with complete runtime-function records")
	}
	b, err := p.raw(d.rva, d.size)
	if err != nil {
		return err
	}
	var previous uint32
	for pos := uint32(0); pos < d.size; pos += recordSize {
		begin := u32(b[pos:])
		if !p.executable(begin) || (pos != 0 && begin <= previous) {
			return fmt.Errorf("invalid DLL: unsorted or nonexecutable runtime-function record")
		}
		previous = begin
		unwind := u32(b[pos+4:])
		if p.arch == "amd64" {
			end := unwind
			if end <= begin || end > p.imageSize || !p.executable(end-1) {
				return fmt.Errorf("invalid DLL: exception function range outside executable data")
			}
			unwind = u32(b[pos+8:])
		} else if unwind&3 != 0 {
			if unwind&3 == 3 {
				return fmt.Errorf("invalid DLL: reserved ARM64 unwind encoding")
			}
			continue // Packed ARM64 unwind metadata lives in this record.
		}
		if !p.readable(unwind, 4) {
			return fmt.Errorf("invalid DLL: unreadable unwind metadata")
		}
		if _, err := p.raw(unwind, 4); err != nil {
			return err
		}
	}
	return nil
}

func (p *peImage) export(name string) (uint32, error) {
	d := p.dirs[0]
	if d.rva == 0 || d.size < 40 {
		return 0, fmt.Errorf("DLL has no export directory")
	}
	h, err := p.raw(d.rva, 40)
	if err != nil {
		return 0, err
	}
	nfunc, nnames := u32(h[20:]), u32(h[24:])
	if nfunc > maxDLLSize/4 || nnames > maxDLLSize/4 {
		return 0, fmt.Errorf("invalid DLL: invalid export counts")
	}
	funcs, err := p.raw(u32(h[28:]), nfunc*4)
	if err != nil {
		return 0, err
	}
	names, err := p.raw(u32(h[32:]), nnames*4)
	if err != nil {
		return 0, err
	}
	ordinals, err := p.raw(u32(h[36:]), nnames*2)
	if err != nil {
		return 0, err
	}
	for i := uint32(0); i < nnames; i++ {
		n, err := p.cstring(u32(names[i*4:]))
		if err != nil {
			return 0, err
		}
		ordinal := uint32(u16(ordinals[i*2:]))
		if ordinal >= nfunc {
			return 0, fmt.Errorf("invalid DLL: export ordinal outside function table")
		}
		if n != name {
			continue
		}
		rva := u32(funcs[ordinal*4:])
		if uint64(rva) >= uint64(d.rva) && uint64(rva) < uint64(d.rva)+uint64(d.size) {
			return 0, fmt.Errorf("export %q is forwarded; an exported function in this DLL is required", name)
		}
		if !p.executable(rva) {
			return 0, fmt.Errorf("export %q does not point to executable code", name)
		}
		return rva, nil
	}
	return 0, fmt.Errorf("DLL does not export %q", name)
}

func (p *peImage) validateRelocations(stripped bool) error {
	d := p.dirs[5]
	if d.size == 0 || stripped {
		return fmt.Errorf("unsupported DLL: base relocations are required")
	}
	b, err := p.raw(d.rva, d.size)
	if err != nil {
		return err
	}
	for len(b) != 0 {
		if len(b) < 8 {
			return fmt.Errorf("invalid DLL: truncated relocation block")
		}
		page, size := u32(b), u32(b[4:])
		if size < 8 || size%2 != 0 || uint64(size) > uint64(len(b)) || page%4096 != 0 {
			return fmt.Errorf("invalid DLL: malformed relocation block")
		}
		for pos := uint32(8); pos < size; pos += 2 {
			x := u16(b[pos:])
			kind := x >> 12
			if kind == 0 {
				continue
			}
			if (p.ptrSize == 4 && kind != 3) || (p.ptrSize == 8 && kind != 10) {
				return fmt.Errorf("unsupported DLL: relocation type %d for %s", kind, p.arch)
			}
			if !fits(uint64(page)+uint64(x&4095), uint64(p.ptrSize), uint64(p.imageSize)) {
				return fmt.Errorf("invalid DLL: relocation target outside image")
			}
		}
		b = b[size:]
	}
	return nil
}

func (p *peImage) pointer(b []byte) uint64 {
	if p.ptrSize == 4 {
		return uint64(u32(b))
	}
	return binary.LittleEndian.Uint64(b)
}

func (p *peImage) validateImports() error {
	d := p.dirs[1]
	if d.rva == 0 {
		return nil
	}
	b, err := p.raw(d.rva, d.size)
	if err != nil {
		return err
	}
	for off := 0; off+20 <= len(b); off += 20 {
		h := b[off : off+20]
		if bytes.Equal(h, make([]byte, 20)) {
			return nil
		}
		name, err := p.cstring(u32(h[12:]))
		if err != nil {
			return err
		}
		if name == "" || len(name) >= 512 {
			return fmt.Errorf("invalid DLL: imported module name must contain 1..511 bytes")
		}
		lookup, iat := u32(h), u32(h[16:])
		if lookup == 0 {
			lookup = iat
		}
		if lookup == 0 || iat == 0 {
			return fmt.Errorf("invalid DLL: missing import thunks")
		}
		terminated := false
		for i := uint64(0); i < uint64(p.imageSize)/uint64(p.ptrSize); i++ {
			x := uint64(lookup) + i*uint64(p.ptrSize)
			if x > uint64(^uint32(0)) || !fits(uint64(iat)+i*uint64(p.ptrSize), uint64(p.ptrSize), uint64(p.imageSize)) {
				break
			}
			t, err := p.raw(uint32(x), p.ptrSize)
			if err != nil {
				return err
			}
			v := p.pointer(t)
			if v == 0 {
				terminated = true
				break
			}
			ordinalFlag := uint64(1) << (p.ptrSize*8 - 1)
			if v&ordinalFlag != 0 {
				if v & ^(ordinalFlag|65535) != 0 {
					return fmt.Errorf("invalid DLL: malformed import ordinal")
				}
			} else {
				if v > uint64(^uint32(0))-2 {
					return fmt.Errorf("invalid DLL: import name RVA overflow")
				}
				if _, err := p.raw(uint32(v), 2); err != nil {
					return err
				}
				name, err := p.cstring(uint32(v) + 2)
				if err != nil {
					return err
				}
				if name == "" {
					return fmt.Errorf("invalid DLL: empty imported symbol")
				}
			}
		}
		if !terminated {
			return fmt.Errorf("invalid DLL: unterminated import table")
		}
	}
	return fmt.Errorf("invalid DLL: unterminated import directory")
}

func (p *peImage) validateTLS() error {
	d := p.dirs[9]
	if d.rva == 0 {
		return nil
	}
	size := p.ptrSize*4 + 8
	if d.size < size {
		return fmt.Errorf("invalid DLL: truncated TLS directory")
	}
	if !p.readable(d.rva, size) {
		return fmt.Errorf("invalid DLL: TLS directory must remain readable after mapping")
	}
	b, err := p.raw(d.rva, size)
	if err != nil {
		return err
	}
	start, end := p.pointer(b), p.pointer(b[p.ptrSize:])
	if u32(b[p.ptrSize*4:]) != 0 {
		return fmt.Errorf("unsupported DLL: native static TLS zero-fill storage is unsupported")
	}
	index := p.pointer(b[p.ptrSize*2:])
	if index != 0 && (index < p.base || !fits(index-p.base, 4, uint64(p.imageSize))) {
		return fmt.Errorf("invalid DLL: TLS index outside image")
	}
	if start != 0 || end != 0 {
		if start < p.base || end < start || end-p.base > uint64(p.imageSize) {
			return fmt.Errorf("invalid DLL: TLS template outside image")
		}
		// MinGW emits zero-filled CRT boundary markers even with emulated TLS.
		// This is a compatibility check, not a proof that a DLL never uses native
		// static TLS. See README for the runtime limitation.
		if end-start > 16 {
			return fmt.Errorf("unsupported DLL: native static TLS storage is unsupported; use dynamic/emulated TLS")
		}
		template, err := p.raw(uint32(start-p.base), uint32(end-start))
		if err != nil {
			return err
		}
		for _, v := range template {
			if v != 0 {
				return fmt.Errorf("unsupported DLL: initialized native static TLS is unsupported")
			}
		}
	}
	callbacks := p.pointer(b[p.ptrSize*3:])
	if callbacks == 0 {
		return nil
	}
	if callbacks < p.base || callbacks-p.base >= uint64(p.imageSize) {
		return fmt.Errorf("invalid DLL: TLS callbacks outside image")
	}
	for i := uint64(0); i < 1024; i++ {
		rva := callbacks - p.base + i*uint64(p.ptrSize)
		if rva > uint64(^uint32(0)) {
			break
		}
		if !p.readable(uint32(rva), p.ptrSize) {
			return fmt.Errorf("invalid DLL: TLS callback array must remain readable after mapping")
		}
		x, err := p.raw(uint32(rva), p.ptrSize)
		if err != nil {
			return err
		}
		fn := p.pointer(x)
		if fn == 0 {
			return nil
		}
		if fn < p.base || fn-p.base > uint64(^uint32(0)) || !p.executable(uint32(fn-p.base)) {
			return fmt.Errorf("invalid DLL: TLS callback is not executable")
		}
	}
	return fmt.Errorf("invalid DLL: unterminated TLS callback array")
}
