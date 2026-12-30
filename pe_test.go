package churro

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

// testDLL is a small, self-contained PE image. Its three sections contain code,
// exports/optional import and TLS tables, and a real base relocation. Keeping
// these tests independent of a compiler makes malformed-input checks portable.
type testDLL struct {
	b                   []byte
	opt, dirs, sections int
	ptr                 int
	base                uint64
}

func newTestDLL(arch string) *testDLL {
	f := &testDLL{b: make([]byte, 0xc00), opt: 0x98, ptr: 8, base: 0x180000000}
	machine, magic, optionalSize, directoryOffset := uint16(0x8664), uint16(0x20b), 240, 112
	if arch == "386" {
		machine, magic, optionalSize, directoryOffset = 0x14c, 0x10b, 224, 96
		f.ptr, f.base = 4, 0x10000000
	} else if arch == "arm64" {
		machine = 0xaa64
	}
	f.dirs, f.sections = f.opt+directoryOffset, f.opt+optionalSize
	copy(f.b, "MZ")
	f.put32(60, 0x80)
	copy(f.b[0x80:], "PE\x00\x00")
	f.put16(0x84, machine)
	f.put16(0x86, 3)
	f.put16(0x94, uint16(optionalSize))
	f.put16(0x96, 0x2002) // DLL and executable image, relocations retained.
	f.put16(f.opt, magic)
	f.put32(f.opt+16, 0x1000)
	if f.ptr == 4 {
		f.put32(f.opt+28, uint32(f.base))
	} else {
		f.put64(f.opt+24, f.base)
	}
	f.put32(f.opt+32, 0x1000)
	f.put32(f.opt+36, 0x200)
	f.put32(f.opt+56, 0x4000)
	f.put32(f.opt+60, 0x400)
	f.put32(f.dirs-4, 16)
	for i, s := range []struct {
		name                  string
		rva, raw, size, flags uint32
	}{
		{".text", 0x1000, 0x400, 0x200, 0x60000020},
		{".rdata", 0x2000, 0x600, 0x400, 0x40000040},
		{".reloc", 0x3000, 0xa00, 0x200, 0x42000040},
	} {
		h := f.sections + i*40
		copy(f.b[h:], s.name)
		f.put32(h+8, s.size)
		f.put32(h+12, s.rva)
		f.put32(h+16, s.size)
		f.put32(h+20, s.raw)
		f.put32(h+36, s.flags)
	}
	f.b[0x400], f.b[0x404] = 0xc3, 0xc3
	if arch == "arm64" {
		f.put32(0x400, 0xd65f03c0) // ret
		f.put32(0x404, 0xd65f03c0)
	}
	f.pointer(0x410, f.base+0x1000)
	f.directory(0, 0x2000, 0xc0)
	f.put32(0x610, 1)      // Ordinal base.
	f.put32(0x614, 2)      // NumberOfFunctions.
	f.put32(0x618, 2)      // NumberOfNames.
	f.put32(0x61c, 0x2040) // AddressOfFunctions.
	f.put32(0x620, 0x2050) // AddressOfNames.
	f.put32(0x624, 0x2060) // AddressOfNameOrdinals.
	f.put32(0x640, 0x1000)
	f.put32(0x644, 0x1004)
	f.put32(0x650, 0x2080)
	f.put32(0x654, 0x2090)
	f.put16(0x660, 0)
	f.put16(0x662, 1)
	copy(f.b[0x680:], "StartW\x00")
	copy(f.b[0x690:], "Other\x00")
	f.directory(5, 0x3000, 12)
	f.put32(0xa00, 0x1000)
	f.put32(0xa04, 12)
	kind := uint16(10)
	if f.ptr == 4 {
		kind = 3
	}
	f.put16(0xa08, kind<<12|0x10)
	return f
}

func (f *testDLL) put16(off int, n uint16) { binary.LittleEndian.PutUint16(f.b[off:], n) }
func (f *testDLL) put32(off int, n uint32) { binary.LittleEndian.PutUint32(f.b[off:], n) }
func (f *testDLL) put64(off int, n uint64) { binary.LittleEndian.PutUint64(f.b[off:], n) }
func (f *testDLL) directory(index int, rva, size uint32) {
	f.put32(f.dirs+index*8, rva)
	f.put32(f.dirs+index*8+4, size)
}
func (f *testDLL) pointer(off int, n uint64) {
	if f.ptr == 4 {
		f.put32(off, uint32(n))
	} else {
		f.put64(off, n)
	}
}
func (f *testDLL) imports() {
	f.directory(1, 0x2100, 40)
	f.put32(0x700, 0x2160)
	f.put32(0x70c, 0x2140)
	f.put32(0x710, 0x2180)
	copy(f.b[0x740:], "kernel32.dll\x00")
	f.pointer(0x760, 0x21a0)
	f.pointer(0x780, 0x21a0)
	copy(f.b[0x7a2:], "GetCurrentProcessId\x00")
}
func (f *testDLL) tls() {
	f.directory(9, 0x2200, uint32(f.ptr*4+8))
	f.pointer(0x800, f.base+0x2280)
	f.pointer(0x800+f.ptr, f.base+0x2284)
	f.pointer(0x800+f.ptr*2, f.base+0x2290)
	f.pointer(0x800+f.ptr*3, f.base+0x22a0)
	f.pointer(0x8a0, f.base+0x1004)
}

func TestParseDLLArchitectures(t *testing.T) {
	for _, arch := range []string{"386", "amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) {
			f := newTestDLL(arch)
			f.imports()
			f.tls()
			original := bytes.Clone(f.b)
			p, err := parseDLL(f.b)
			if err != nil {
				t.Fatal(err)
			}
			if p.arch != arch || p.ptrSize != uint32(f.ptr) || p.base != f.base {
				t.Fatalf("wrong architecture metadata: arch=%s ptr=%d base=%#x", p.arch, p.ptrSize, p.base)
			}
			for name, want := range map[string]uint32{"StartW": 0x1000, "Other": 0x1004} {
				got, err := p.export(name)
				if err != nil || got != want {
					t.Errorf("export(%q) = %#x, %v; want %#x", name, got, err, want)
				}
			}
			if !bytes.Equal(f.b, original) {
				t.Fatal("parsing mutated caller's DLL")
			}
		})
	}
}

func TestParseDLLRejectsMalformedPE(t *testing.T) {
	tests := []struct {
		name string
		edit func(*testDLL)
	}{
		{"DOS signature", func(f *testDLL) { f.b[0] = 0 }},
		{"PE signature", func(f *testDLL) { f.b[0x80] = 0 }},
		{"PE offset before DOS header", func(f *testDLL) { f.put32(60, 16) }},
		{"PE offset overflow", func(f *testDLL) { f.put32(60, 0xfffffff0) }},
		{"not DLL", func(f *testDLL) { f.put16(0x96, 2) }},
		{"not executable", func(f *testDLL) { f.put16(0x96, 0x2000) }},
		{"ARM64EC", func(f *testDLL) { f.put16(0x84, 0xa641) }},
		{"unsupported machine", func(f *testDLL) { f.put16(0x84, 0x1c4) }},
		{"wrong optional magic", func(f *testDLL) { f.put16(f.opt, 0x10b) }},
		{"no sections", func(f *testDLL) { f.put16(0x86, 0) }},
		{"too many sections", func(f *testDLL) { f.put16(0x86, 97) }},
		{"short optional header", func(f *testDLL) { f.put16(0x94, 16) }},
		{"truncated section headers", func(f *testDLL) { f.put16(0x94, 0xffff) }},
		{"zero file alignment", func(f *testDLL) { f.put32(f.opt+36, 0) }},
		{"non-power file alignment", func(f *testDLL) { f.put32(f.opt+36, 0x300) }},
		{"small file alignment", func(f *testDLL) { f.put32(f.opt+36, 0x100) }},
		{"small section alignment", func(f *testDLL) { f.put32(f.opt+32, 0x200) }},
		{"non-power section alignment", func(f *testDLL) { f.put32(f.opt+32, 0x1800) }},
		{"zero image size", func(f *testDLL) { f.put32(f.opt+56, 0) }},
		{"oversized image", func(f *testDLL) { f.put32(f.opt+56, 0xfffff000) }},
		{"unaligned image size", func(f *testDLL) { f.put32(f.opt+56, 0x4001) }},
		{"zero headers", func(f *testDLL) { f.put32(f.opt+60, 0) }},
		{"headers exclude section table", func(f *testDLL) { f.put32(f.opt+60, 0x200); f.put16(0x86, 4) }},
		{"headers exceed file", func(f *testDLL) { f.put32(f.opt+60, 0x1000) }},
		{"unaligned headers", func(f *testDLL) { f.put32(f.opt+60, 0x401) }},
		{"unaligned image base", func(f *testDLL) { f.put64(f.opt+24, f.base+1) }},
		{"image base overflow", func(f *testDLL) { f.put64(f.opt+24, 0xffffffffffff0000); f.put32(f.opt+56, 0x20000) }},
		{"excess directories", func(f *testDLL) { f.put32(f.dirs-4, 17) }},
		{"incomplete directory RVA", func(f *testDLL) { f.directory(2, 0, 4) }},
		{"incomplete directory size", func(f *testDLL) { f.directory(2, 0x2000, 0) }},
		{"directory outside image", func(f *testDLL) { f.directory(2, 0x3fff, 8) }},
		{"directory arithmetic overflow", func(f *testDLL) { f.directory(2, 0xfffffff0, 32) }},
		{"unaligned certificate", func(f *testDLL) { f.directory(4, 0x201, 8) }},
		{"certificate outside file", func(f *testDLL) { f.directory(4, 0xc00, 8) }},
		{"managed DLL", func(f *testDLL) { f.directory(14, 0x2200, 72) }},
		{"delay imports", func(f *testDLL) { f.directory(13, 0x2200, 32) }},
		{"non-executable DllMain", func(f *testDLL) { f.put32(f.opt+16, 0x2000) }},
		{"DllMain in virtual zero fill", func(f *testDLL) { f.put32(f.sections+8, 0x300); f.put32(f.opt+16, 0x1200) }},
		{"section RVA overflow", func(f *testDLL) { f.put32(f.sections+12, 0xfffff000) }},
		{"section size overflow", func(f *testDLL) { f.put32(f.sections+8, 0xffffffff) }},
		{"misaligned section RVA", func(f *testDLL) { f.put32(f.sections+12, 0x1001) }},
		{"overlapping sections", func(f *testDLL) { f.put32(f.sections+40+12, 0x1000) }},
		{"overlapping raw data", func(f *testDLL) { f.put32(f.sections+40+20, 0x400) }},
		{"raw data inside headers", func(f *testDLL) { f.put32(f.sections+20, 0x200) }},
		{"misaligned raw pointer", func(f *testDLL) { f.put32(f.sections+20, 0x401) }},
		{"misaligned raw size", func(f *testDLL) { f.put32(f.sections+16, 0x201) }},
		{"raw pointer overflow", func(f *testDLL) { f.put32(f.sections+20, 0xfffffe00) }},
		{"missing relocations", func(f *testDLL) { f.directory(5, 0, 0) }},
		{"stripped relocations", func(f *testDLL) { f.put16(0x96, 0x2003) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newTestDLL("amd64")
			tt.edit(f)
			if _, err := parseDLL(f.b); err == nil {
				t.Fatal("accepted malformed or unsupported DLL")
			}
		})
	}
	t.Run("386 base arithmetic overflow", func(t *testing.T) {
		f := newTestDLL("386")
		f.put32(f.opt+28, 0xffff0000)
		f.put32(f.opt+56, 0x20000)
		if _, err := parseDLL(f.b); err == nil {
			t.Fatal("accepted 32-bit image spanning the address-space boundary")
		}
	})
}

func TestParseDLLTruncations(t *testing.T) {
	for _, arch := range []string{"386", "amd64", "arm64"} {
		f := newTestDLL(arch)
		for n := 0; n < len(f.b); n++ {
			if _, err := parseDLL(f.b[:n]); err == nil {
				t.Fatalf("%s accepted DLL truncated to %d bytes", arch, n)
			}
		}
	}
}

func TestParseDLLSupportedVariations(t *testing.T) {
	for _, tt := range []struct {
		name string
		edit func(*testDLL)
	}{
		{"no DllMain", func(f *testDLL) { f.put32(f.opt+16, 0) }},
		{"file-offset certificate directory", func(f *testDLL) { f.directory(4, 0xb00, 16) }},
		{"zero-size global pointer", func(f *testDLL) { f.directory(8, 0x2200, 0) }},
		{"raw padding larger than virtual size", func(f *testDLL) { f.put32(f.sections+8, 0x100) }},
		{"callbacks without static template", func(f *testDLL) {
			f.tls()
			f.pointer(0x800, 0)
			f.pointer(0x800+f.ptr, 0)
			f.pointer(0x800+f.ptr*2, 0)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newTestDLL("amd64")
			tt.edit(f)
			if _, err := parseDLL(f.b); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestExportAliases(t *testing.T) {
	f := newTestDLL("amd64")
	f.put32(0x614, 1) // Two names for one function is valid PE export aliasing.
	f.put16(0x662, 0)
	p, err := parseDLL(f.b)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"StartW", "Other"} {
		if got, err := p.export(name); err != nil || got != 0x1000 {
			t.Errorf("alias %q = %#x, %v; want %#x", name, got, err, 0x1000)
		}
	}
}

func TestExportValidation(t *testing.T) {
	tests := []struct {
		name string
		edit func(*testDLL)
	}{
		{"no exports", func(f *testDLL) { f.directory(0, 0, 0) }},
		{"short export directory", func(f *testDLL) { f.directory(0, 0x2000, 39) }},
		{"export directory not file backed", func(f *testDLL) { f.directory(0, 0x2400, 40) }},
		{"huge function count", func(f *testDLL) { f.put32(0x614, 0xffffffff) }},
		{"huge name count", func(f *testDLL) { f.put32(0x618, 0xffffffff) }},
		{"invalid ordinal", func(f *testDLL) { f.put16(0x660, 2) }},
		{"missing function table", func(f *testDLL) { f.put32(0x61c, 0x2400) }},
		{"missing name table", func(f *testDLL) { f.put32(0x620, 0x2400) }},
		{"missing ordinal table", func(f *testDLL) { f.put32(0x624, 0x2400) }},
		{"invalid name RVA", func(f *testDLL) { f.put32(0x650, 0xffffffff) }},
		{"unterminated export name", func(f *testDLL) { f.put32(0x650, 0x23f0); copy(f.b[0x9f0:], strings.Repeat("x", 16)) }},
		{"forwarded export", func(f *testDLL) { f.put32(0x640, 0x20a0); copy(f.b[0x6a0:], "other.StartW\x00") }},
		{"data export", func(f *testDLL) { f.put32(0x640, 0x2200) }},
		{"null export", func(f *testDLL) { f.put32(0x640, 0) }},
		{"export in zero-filled tail", func(f *testDLL) { f.put32(f.sections+8, 0x300); f.put32(0x640, 0x1200) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newTestDLL("amd64")
			tt.edit(f)
			p, err := parseDLL(f.b)
			if err != nil {
				t.Fatalf("fixture failed before export validation: %v", err)
			}
			if _, err := p.export("StartW"); err == nil {
				t.Fatal("accepted invalid export")
			}
		})
	}
	p, err := parseDLL(newTestDLL("amd64").b)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Missing", "startw", "_StartW"} {
		if _, err := p.export(name); err == nil {
			t.Errorf("accepted absent, case-changed, or decorated export %q", name)
		}
	}
}

func TestImportValidation(t *testing.T) {
	for _, arch := range []string{"386", "amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) {
			for _, mode := range []string{"named", "ordinal", "IAT fallback"} {
				t.Run(mode, func(t *testing.T) {
					f := newTestDLL(arch)
					f.imports()
					if mode == "ordinal" {
						f.pointer(0x760, uint64(1)<<(f.ptr*8-1)|7)
					} else if mode == "IAT fallback" {
						f.put32(0x700, 0)
					}
					if _, err := parseDLL(f.b); err != nil {
						t.Fatal(err)
					}
				})
			}
			for _, tt := range []struct {
				name string
				edit func(*testDLL)
			}{
				{"missing terminator descriptor", func(f *testDLL) { f.directory(1, 0x2100, 20) }},
				{"truncated descriptor", func(f *testDLL) { f.directory(1, 0x2100, 19) }},
				{"empty module name", func(f *testDLL) { f.b[0x740] = 0 }},
				{"module name outside image", func(f *testDLL) { f.put32(0x70c, 0xfffffff0) }},
				{"missing IAT", func(f *testDLL) { f.put32(0x710, 0) }},
				{"missing all thunks", func(f *testDLL) { f.put32(0x700, 0); f.put32(0x710, 0) }},
				{"IAT outside image", func(f *testDLL) { f.put32(0x710, 0xfffffffc) }},
				{"lookup outside image", func(f *testDLL) { f.put32(0x700, 0xfffffffc) }},
				{"empty imported symbol", func(f *testDLL) { f.b[0x7a2] = 0 }},
				{"unbacked import hint", func(f *testDLL) {
					// The symbol string is backed, but its preceding hint is in
					// the RVA gap before .rdata. Both belong to one import record.
					f.pointer(0x760, 0x1ffe)
					copy(f.b[0x600:], "GetCurrentProcessId\x00")
				}},
				{"partially unbacked import hint", func(f *testDLL) {
					f.pointer(0x760, 0x1fff)
					copy(f.b[0x601:], "GetCurrentProcessId\x00")
				}},
				{"malformed import ordinal", func(f *testDLL) { f.pointer(0x760, uint64(1)<<(f.ptr*8-1)|0x10007) }},
				{"unterminated thunk array", func(f *testDLL) { f.put32(0x700, uint32(0x2400-f.ptr)); f.pointer(0xa00-f.ptr, 0x21a0) }},
			} {
				t.Run(tt.name, func(t *testing.T) {
					f := newTestDLL(arch)
					f.imports()
					tt.edit(f)
					if _, err := parseDLL(f.b); err == nil {
						t.Fatal("accepted malformed imports")
					}
				})
			}
		})
	}
	t.Run("64-bit import name RVA overflow", func(t *testing.T) {
		f := newTestDLL("amd64")
		f.imports()
		f.pointer(0x760, 0xffffffff)
		if _, err := parseDLL(f.b); err == nil {
			t.Fatal("accepted overflowing hint/name RVA")
		}
	})
}

func TestRelocationValidation(t *testing.T) {
	for _, arch := range []string{"386", "amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) {
			for _, tt := range []struct {
				name string
				edit func(*testDLL)
			}{
				{"truncated block header", func(f *testDLL) { f.directory(5, 0x3000, 6) }},
				{"block smaller than header", func(f *testDLL) { f.put32(0xa04, 4) }},
				{"odd block size", func(f *testDLL) { f.put32(0xa04, 9) }},
				{"block past directory end", func(f *testDLL) { f.put32(0xa04, 0xfffffffe) }},
				{"trailing truncated block", func(f *testDLL) { f.directory(5, 0x3000, 14) }},
				{"unaligned page", func(f *testDLL) { f.put32(0xa00, 0x1001) }},
				{"page outside image", func(f *testDLL) { f.put32(0xa00, 0xfffff000) }},
				{"target crosses image end", func(f *testDLL) { f.put32(0xa00, 0x3000); f.put16(0xa08, u16(f.b[0xa08:])&0xf000|0xfff) }},
				{"wrong relocation width", func(f *testDLL) {
					kind := uint16(3)
					if f.ptr == 4 {
						kind = 10
					}
					f.put16(0xa08, kind<<12|0x10)
				}},
				{"unsupported relocation", func(f *testDLL) { f.put16(0xa08, 0x5010) }},
			} {
				t.Run(tt.name, func(t *testing.T) {
					f := newTestDLL(arch)
					tt.edit(f)
					if _, err := parseDLL(f.b); err == nil {
						t.Fatal("accepted malformed or unsupported relocations")
					}
				})
			}
		})
	}
}

func TestTLSValidation(t *testing.T) {
	for _, arch := range []string{"386", "amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) {
			for _, tt := range []struct {
				name string
				edit func(*testDLL)
			}{
				{"short directory", func(f *testDLL) { f.directory(9, 0x2200, uint32(f.ptr*4+7)) }},
				{"template below image", func(f *testDLL) { f.pointer(0x800, f.base-1) }},
				{"reversed template", func(f *testDLL) { f.pointer(0x800+f.ptr, f.base+0x227f) }},
				{"template outside image", func(f *testDLL) { f.pointer(0x800+f.ptr, f.base+0x4001) }},
				{"large static template", func(f *testDLL) { f.pointer(0x800+f.ptr, f.base+0x22a0) }},
				{"initialized static TLS", func(f *testDLL) { f.b[0x880] = 1 }},
				{"static TLS zero fill", func(f *testDLL) { f.put32(0x800+f.ptr*4, 4) }},
				{"zero-fill-only static TLS", func(f *testDLL) { f.pointer(0x800, 0); f.pointer(0x800+f.ptr, 0); f.put32(0x800+f.ptr*4, 4) }},
				{"index below image", func(f *testDLL) { f.pointer(0x800+f.ptr*2, f.base-1) }},
				{"index crosses image boundary", func(f *testDLL) { f.pointer(0x800+f.ptr*2, f.base+0x3fff) }},
				{"callbacks below image", func(f *testDLL) { f.pointer(0x800+f.ptr*3, f.base-1) }},
				{"callbacks outside image", func(f *testDLL) { f.pointer(0x800+f.ptr*3, f.base+0x4000) }},
				{"nonexecutable callback", func(f *testDLL) { f.pointer(0x8a0, f.base+0x2000) }},
				{"callback outside image", func(f *testDLL) { f.pointer(0x8a0, f.base+0x4000) }},
				{"unterminated callback array", func(f *testDLL) {
					f.pointer(0x800+f.ptr*3, f.base+uint64(0x2400-f.ptr))
					f.pointer(0xa00-f.ptr, f.base+0x1000)
				}},
			} {
				t.Run(tt.name, func(t *testing.T) {
					f := newTestDLL(arch)
					f.tls()
					tt.edit(f)
					if _, err := parseDLL(f.b); err == nil {
						t.Fatal("accepted malformed or unsupported TLS")
					}
				})
			}
		})
	}
}

func TestRawRVABounds(t *testing.T) {
	f := newTestDLL("amd64")
	f.put32(f.sections+8, 0x300)
	p, err := parseDLL(f.b)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []struct{ rva, size uint32 }{{0, 2}, {0x1000, 0x200}, {0x2000, 0x400}} {
		if b, err := p.raw(r.rva, r.size); err != nil || len(b) != int(r.size) {
			t.Errorf("raw(%#x, %#x) = %d bytes, %v", r.rva, r.size, len(b), err)
		}
	}
	for _, r := range []struct{ rva, size uint32 }{{0x3ff, 2}, {0x1200, 1}, {0x11ff, 2}, {0x2400, 1}, {0xffffffff, 2}, {0x1000, 0xffffffff}} {
		if _, err := p.raw(r.rva, r.size); err == nil {
			t.Errorf("accepted unbacked/overflowing raw(%#x, %#x)", r.rva, r.size)
		}
	}
}

func TestImportedModuleNameLimit(t *testing.T) {
	for _, length := range []int{511, 512} {
		f := newTestDLL("amd64")
		f.imports()
		f.put32(0x70c, 0x2200)
		// Extend the readable section into its ordinary virtual tail, preserving
		// file backing for the module string and relocating .reloc raw data.
		f.b = append(f.b[:0xa00], append(make([]byte, 0x200), f.b[0xa00:]...)...)
		f.put32(f.sections+40+8, 0x600)
		f.put32(f.sections+40+16, 0x600)
		f.put32(f.sections+80+20, 0xc00)
		copy(f.b[0x800:], strings.Repeat("a", length)+"\x00")
		_, err := parseDLL(f.b)
		if length == 511 && err != nil {
			t.Errorf("511-byte imported module name rejected: %v", err)
		}
		if length == 512 && err == nil {
			t.Fatal("accepted imported module name exceeding loader's 511-byte limit")
		}
	}
}

func TestTLSReadableMetadata(t *testing.T) {
	for _, arch := range []string{"386", "amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				edit      func(*testDLL)
				wantValid bool
			}{
				{"unreadable directory", func(f *testDLL) { f.put32(f.sections+40+36, 0x40) }, false},
				{"writable directory remains readable", func(f *testDLL) { f.put32(f.sections+40+36, 0x80000040) }, true},
				{"unreadable callback array", func(f *testDLL) {
					f.pointer(0x800+f.ptr*3, f.base+0x3100)
					f.pointer(0xb00, f.base+0x1004)
					f.put32(f.sections+80+36, 0x02000040)
				}, false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					f := newTestDLL(arch)
					f.tls()
					tc.edit(f)
					_, err := parseDLL(f.b)
					if (err == nil) != tc.wantValid {
						t.Fatalf("valid=%t, want=%t: %v", err == nil, tc.wantValid, err)
					}
				})
			}
		})
	}
}

func TestTLSCallbackLimit(t *testing.T) {
	for _, arch := range []string{"386", "amd64", "arm64"} {
		for _, count := range []int{1023, 1024} {
			f := newTestDLL(arch)
			f.tls()
			f.b = append(f.b, make([]byte, 0x2000)...)
			f.put32(f.sections+80+8, 0x2200)
			f.put32(f.sections+80+16, 0x2200)
			f.put32(f.opt+56, 0x6000)
			f.pointer(0x800+f.ptr*3, f.base+0x3100)
			for i := 0; i < count; i++ {
				f.pointer(0xb00+i*f.ptr, f.base+0x1000)
			}
			_, err := parseDLL(f.b)
			if count == 1023 && err != nil {
				t.Errorf("%s rejected 1023 TLS callbacks plus terminator: %v", arch, err)
			}
			if count == 1024 && err == nil {
				t.Errorf("%s accepted TLS terminator beyond loader's 1024 array slots", arch)
			}
		}
	}
}

func (f *testDLL) unwind(arch string) {
	if arch == "amd64" {
		f.directory(3, 0x2200, 24)
		f.put32(0x800, 0x1000)
		f.put32(0x804, 0x1004)
		f.put32(0x808, 0x2280)
		f.put32(0x80c, 0x1004)
		f.put32(0x810, 0x1008)
		f.put32(0x814, 0x2280)
		f.put32(0x880, 1) // Version 1 UNWIND_INFO, no prolog or unwind codes.
	} else {
		f.directory(3, 0x2200, 16)
		f.put32(0x800, 0x1000)
		f.put32(0x804, 0x2280)
		f.put32(0x808, 0x1004)
		f.put32(0x80c, 0x2280)
		f.put32(0x880, 1<<27|1)    // One instruction, one word of unwind opcodes.
		f.put32(0x884, 0xe4e4e4e4) // ARM64 end opcodes.
	}
}

func TestUnwindValidation(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) {
			f := newTestDLL(arch)
			f.unwind(arch)
			if _, err := parseDLL(f.b); err != nil {
				t.Fatalf("valid runtime-function records rejected: %v", err)
			}
			for _, tc := range []struct {
				name string
				edit func(*testDLL)
			}{
				{"incomplete record", func(f *testDLL) { f.directory(3, 0x2200, 7) }},
				{"unreadable table", func(f *testDLL) { f.put32(f.sections+40+36, 0x40) }},
				{"table in zero-filled section tail", func(f *testDLL) { f.put32(f.sections+40+8, 0x800); f.directory(3, 0x2400, 24) }},
				{"nonexecutable begin", func(f *testDLL) { f.put32(0x800, 0x2000) }},
				{"unsorted functions", func(f *testDLL) {
					f.put32(0x800, 0x1004)
					if arch == "amd64" {
						f.put32(0x804, 0x1008)
						f.put32(0x80c, 0x1000)
					} else {
						f.put32(0x808, 0x1000)
					}
				}},
				{"metadata in unbacked tail", func(f *testDLL) {
					f.put32(f.sections+40+8, 0x800)
					if arch == "amd64" {
						f.put32(0x808, 0x2400)
					} else {
						f.put32(0x804, 0x2400)
					}
				}},
				{"unreadable metadata", func(f *testDLL) {
					f.put32(f.sections+80+36, 0x02000040)
					if arch == "amd64" {
						f.put32(0x808, 0x3100)
					} else {
						f.put32(0x804, 0x3100)
					}
				}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					f := newTestDLL(arch)
					f.unwind(arch)
					tc.edit(f)
					if _, err := parseDLL(f.b); err == nil {
						t.Fatal("accepted malformed runtime-function metadata")
					}
				})
			}
		})
	}
	for _, end := range []uint32{0x1000, 0x2001, 0xffffffff} {
		f := newTestDLL("amd64")
		f.unwind("amd64")
		f.put32(0x804, end)
		if _, err := parseDLL(f.b); err == nil {
			t.Errorf("accepted invalid amd64 function end %#x", end)
		}
	}
	for _, flag := range []uint32{1, 2, 3} {
		f := newTestDLL("arm64")
		f.unwind("arm64")
		f.put32(0x804, 1<<2|flag)
		_, err := parseDLL(f.b)
		if flag != 3 && err != nil {
			t.Errorf("valid ARM64 packed unwind flag %d rejected: %v", flag, err)
		}
		if flag == 3 && err == nil {
			t.Fatal("accepted reserved ARM64 packed unwind flag")
		}
	}
	t.Run("386 exception table is not registered", func(t *testing.T) {
		f := newTestDLL("386")
		f.directory(3, 0x2200, 7)
		if _, err := parseDLL(f.b); err != nil {
			t.Fatalf("64-bit runtime-function constraints applied to 386: %v", err)
		}
	})
}

func TestCheckedRanges(t *testing.T) {
	for _, tt := range []struct {
		offset, size, limit uint64
		want                bool
	}{
		{0, 0, 0, true}, {4, 4, 8, true}, {8, 0, 8, true},
		{9, 0, 8, false}, {8, 1, 8, false}, {0, 9, 8, false},
		{^uint64(0), 1, ^uint64(0), false}, {^uint64(0) - 1, 2, ^uint64(0), false},
	} {
		if got := fits(tt.offset, tt.size, tt.limit); got != tt.want {
			t.Errorf("fits(%d, %d, %d) = %v", tt.offset, tt.size, tt.limit, got)
		}
	}
}

func FuzzParseDLL(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("MZ"))
	for _, arch := range []string{"386", "amd64", "arm64"} {
		fixture := newTestDLL(arch)
		fixture.imports()
		fixture.tls()
		for _, size := range []int{63, 64, 0x98, 0x200, 0x400, 0xa08, len(fixture.b)} {
			f.Add(bytes.Clone(fixture.b[:size]))
		}
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			t.Skip()
		}
		before := bytes.Clone(data)
		if p, err := parseDLL(data); err == nil {
			_, _ = p.export("StartW")
			_, _ = p.export("Other")
		}
		if !bytes.Equal(data, before) {
			t.Fatal("validation changed input")
		}
	})
}
