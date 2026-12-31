package main

import (
	"debug/pe"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestARM64PlatformRegisterAudit(t *testing.T) {
	valid := ".text\nget_peb:\n\tldr x8, [x18, #96]\n\tret\n"
	if err := verifyARM64PlatformRegister(valid); err != nil {
		t.Fatal(err)
	}
	if err := verifyARM64PlatformRegister("// mov x18, x0\n" + valid + ".ascii \"x18\"\n"); err != nil {
		t.Fatal(err)
	}
	for _, instruction := range []string{
		"mov x18, xzr",                // observed in the failing Zig output
		"ldr w18, [x15, x14, lsl #2]", // bootstrap export resolver corrupted TEB
		"neg x18, x0",                 // observed in the failing export resolver
		"ldr x18, [x18, #96]",         // early-clobber/output alias
		"str x18, [sp, #8]",           // unintended register allocation/use
		"ldr x8, [x18, #88]",          // incorrect PEB offset
	} {
		t.Run(instruction, func(t *testing.T) {
			if err := verifyARM64PlatformRegister(valid + instruction + "\n"); err == nil {
				t.Fatal("platform-register misuse accepted")
			}
		})
	}
	if err := verifyARM64PlatformRegister(".text\nret\n"); err == nil {
		t.Fatal("empty audit accepted")
	}
	if err := verifyARM64PlatformRegister(".text\nsvc #0\nret\n", false); err != nil {
		t.Fatalf("syscall-only assembly rejected: %v", err)
	}
	if err := verifyARM64PlatformRegister(".text\nsvc #0\nmov x18, xzr\nret\n", false); err == nil {
		t.Fatal("handwritten x18 write accepted")
	}
}

func TestNormalizeExceptionTableRebasesRecords(t *testing.T) {
	blob := make([]byte, 0x2000)
	binary.LittleEndian.PutUint32(blob[0x100:], 0x1000)
	binary.LittleEndian.PutUint32(blob[0x104:], 0x1010)
	binary.LittleEndian.PutUint32(blob[0x108:], 0x1100)
	blob[0x100] = 1
	ranges := []coffRange{{start: 0, end: uint32(len(blob)), exec: true, read: true}}
	if err := normalizeExceptionTable(blob, 0x100, 12, pe.IMAGE_FILE_MACHINE_AMD64, 0x1000, ranges); err != nil {
		t.Fatal(err)
	}
	if got := binary.LittleEndian.Uint32(blob[0x100:]); got != 1 {
		t.Fatalf("begin = %#x", got)
	}
	if got := binary.LittleEndian.Uint32(blob[0x104:]); got != 0x10 {
		t.Fatalf("end = %#x", got)
	}
	if got := binary.LittleEndian.Uint32(blob[0x108:]); got != 0x100 {
		t.Fatalf("unwind = %#x", got)
	}
}

func TestNormalizeAMD64UnwindRebasesHandler(t *testing.T) {
	blob := make([]byte, 0x2000)
	binary.LittleEndian.PutUint32(blob[0x200:], 1|1<<3)
	binary.LittleEndian.PutUint32(blob[0x204:], 0x1100)
	inBlob := func(offset, length uint32, _ bool) bool { return offset+length <= uint32(len(blob)) }
	if err := normalizeAMD64Unwind(blob, 0x200, 0x1000, inBlob, 0); err != nil {
		t.Fatal(err)
	}
	if got := binary.LittleEndian.Uint32(blob[0x204:]); got != 0x100 {
		t.Fatalf("handler = %#x", got)
	}
}

func TestNormalizeAMD64UnwindRebasesScopeTable(t *testing.T) {
	blob := make([]byte, 0x2000)
	binary.LittleEndian.PutUint32(blob[0x200:], 1|1<<3)
	binary.LittleEndian.PutUint32(blob[0x204:], 0x1100)
	binary.LittleEndian.PutUint32(blob[0x208:], 1)
	for i, value := range []uint32{0x1000, 0x1010, 0x1100, 0x1110} {
		binary.LittleEndian.PutUint32(blob[0x20c+i*4:], value)
	}
	inBlob := func(offset, length uint32, _ bool) bool { return offset+length <= uint32(len(blob)) }
	if err := normalizeAMD64Unwind(blob, 0x200, 0x1000, inBlob, 0); err != nil {
		t.Fatal(err)
	}
	for i, want := range []uint32{0, 0x10, 0x100, 0x110} {
		if got := binary.LittleEndian.Uint32(blob[0x20c+i*4:]); got != want {
			t.Errorf("scope field %d = %#x, want %#x", i, got, want)
		}
	}
}

func TestNormalizeExceptionTableSharedAMD64Handler(t *testing.T) {
	blob := make([]byte, 0x2000)
	for i, begin := range []uint32{0x1000, 0x1020} {
		at := 0x100 + i*12
		binary.LittleEndian.PutUint32(blob[at:], begin)
		binary.LittleEndian.PutUint32(blob[at+4:], begin+0x10)
		binary.LittleEndian.PutUint32(blob[at+8:], 0x1200)
	}
	binary.LittleEndian.PutUint32(blob[0x200:], 1|1<<3)
	binary.LittleEndian.PutUint32(blob[0x204:], 0x1100)
	ranges := []coffRange{{start: 0, end: uint32(len(blob)), exec: true, read: true}}
	if err := normalizeExceptionTable(blob, 0x100, 24, pe.IMAGE_FILE_MACHINE_AMD64, 0x1000, ranges); err != nil {
		t.Fatal(err)
	}
	if got := binary.LittleEndian.Uint32(blob[0x204:]); got != 0x100 {
		t.Fatalf("shared handler = %#x", got)
	}
}

func TestNormalizeARM64UnpackedHandler(t *testing.T) {
	blob := make([]byte, 0x2000)
	binary.LittleEndian.PutUint32(blob[0x100:], 0x1000)
	binary.LittleEndian.PutUint32(blob[0x104:], 0x1200)
	binary.LittleEndian.PutUint32(blob[0x200:], 1<<27|1<<21|1<<20)
	binary.LittleEndian.PutUint32(blob[0x208:], 0x1100)
	ranges := []coffRange{{start: 0, end: uint32(len(blob)), exec: true, read: true}}
	if err := normalizeExceptionTable(blob, 0x100, 8, pe.IMAGE_FILE_MACHINE_ARM64, 0x1000, ranges); err != nil {
		t.Fatal(err)
	}
	if got := binary.LittleEndian.Uint32(blob[0x104:]); got != 0x200 {
		t.Fatalf("unwind RVA = %#x", got)
	}
	if got := binary.LittleEndian.Uint32(blob[0x208:]); got != 0x100 {
		t.Fatalf("handler RVA = %#x", got)
	}
}

func TestRejectARM64ADRP(t *testing.T) {
	blob := make([]byte, 16)
	binary.LittleEndian.PutUint32(blob[4:], 0x90000000)
	ranges := []coffRange{{start: 0, end: 8, exec: true}, {start: 8, end: 16}}
	if err := rejectARM64ADRP(blob, ranges); err == nil {
		t.Fatal("ADRP in executable data accepted")
	}
	binary.LittleEndian.PutUint32(blob[4:], 0x10000000)
	if err := rejectARM64ADRP(blob, ranges); err != nil {
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint32(blob[12:], 0x90000000)
	if err := rejectARM64ADRP(blob, ranges); err != nil {
		t.Fatal(err)
	}
}

func TestNormalizeARM64PackedUnwindPreservesEncoding(t *testing.T) {
	blob := make([]byte, 0x2000)
	binary.LittleEndian.PutUint32(blob[0x100:], 0x1000)
	binary.LittleEndian.PutUint32(blob[0x104:], 0x102000d)
	ranges := []coffRange{{start: 0, end: uint32(len(blob)), exec: true, read: true}}
	if err := normalizeExceptionTable(blob, 0x100, 8, pe.IMAGE_FILE_MACHINE_ARM64, 0x1000, ranges); err != nil {
		t.Fatal(err)
	}
	if got := binary.LittleEndian.Uint32(blob[0x104:]); got != 0x102000d {
		t.Fatalf("packed unwind = %#x", got)
	}
}

type directSyscallFixture struct {
	blob   []byte
	values map[string]uint64
	first  uint64
	config uint64
}

func makeDirectSyscallFixture(architecture string) directSyscallFixture {
	const first = uint64(0x1000)
	f := directSyscallFixture{blob: make([]byte, 0x2000), values: map[string]uint64{}, first: first, config: 0x1000}
	descriptorRVA := uint64(0x400)
	f.values["churro_syscall_descs"] = first + descriptorRVA
	for i, group := range encryptedGroups {
		name := strings.ToLower(group)
		start := uint64(0x800 + i*0x100)
		f.values["churro_"+name+"_start"] = first + start
		f.values["churro_"+name+"_end"] = first + start + 0x100
	}
	for i, service := range directServices {
		rva := uint64(0x100 + i*0x40)
		f.values[service.name] = first + rva
		descriptor := descriptorRVA + uint64(i*directDescriptorSize)
		switch architecture {
		case "amd64":
			code := f.blob[rva : rva+12]
			copy(code, []byte{0x49, 0x89, 0xca, 0x8b, 0x05, 0, 0, 0, 0, 0x0f, 0x05, 0xc3})
			displacement := int32(int64(descriptor) - int64(rva+9))
			binary.LittleEndian.PutUint32(code[5:9], uint32(displacement))
		case "386":
			code := f.blob[rva : rva+48]
			copy(code, []byte{
				0xe8, 0, 0, 0, 0, 0x58, 0x8b, 0x80, 0, 0, 0, 0,
				0x64, 0x8b, 0x0d, 0xc0, 0, 0, 0, 0x85, 0xc9, 0x74, 0x10,
				0x31, 0xc9, 0x8d, 0x54, 0x24, 0x04, 0x64, 0xff, 0x15, 0xc0, 0, 0, 0,
				0xc2, 0, 0, 0x8d, 0x54, 0x24, 0x04, 0xcd, 0x2e, 0xc2, 0, 0,
			})
			displacement := int32(int64(descriptor) - int64(rva+5))
			binary.LittleEndian.PutUint32(code[8:12], uint32(displacement))
			binary.LittleEndian.PutUint16(code[37:39], service.argBytes)
			binary.LittleEndian.PutUint16(code[46:48], service.argBytes)
		case "arm64":
			binary.LittleEndian.PutUint32(f.blob[rva:], 0xd4000001)
			binary.LittleEndian.PutUint32(f.blob[rva+4:], 0xd65f03c0)
		}
	}
	return f
}

func (f directSyscallFixture) clone() directSyscallFixture {
	clone := directSyscallFixture{blob: append([]byte(nil), f.blob...), values: map[string]uint64{}, first: f.first, config: f.config}
	for name, value := range f.values {
		clone.values[name] = value
	}
	return clone
}

func (f directSyscallFixture) validate(architecture string) error {
	return validateDirectSyscalls(f.blob, f.values, f.first, f.config, architecture)
}

func TestValidateDirectSyscalls(t *testing.T) {
	for _, architecture := range []string{"386", "amd64", "arm64"} {
		t.Run(architecture, func(t *testing.T) {
			if err := makeDirectSyscallFixture(architecture).validate(architecture); err != nil {
				t.Fatal(err)
			}
			for _, service := range directServices {
				f := makeDirectSyscallFixture(architecture)
				rva := f.values[service.name] - f.first
				switch architecture {
				case "386":
					f.blob[rva+37]++ // stdcall return immediate on the WOW64 path
				case "amd64":
					f.blob[rva+5]++ // RIP-relative descriptor displacement
				case "arm64":
					binary.LittleEndian.PutUint32(f.blob[rva:], 0xd4000021) // svc #1
				}
				if err := f.validate(architecture); err == nil {
					t.Errorf("corrupt %s stub accepted", service.name)
				}
			}
		})
	}
}

func TestValidateDirectSyscalls386NativeCleanup(t *testing.T) {
	for i, service := range directServices {
		f := makeDirectSyscallFixture("386")
		rva := f.values[service.name] - f.first
		f.blob[rva+46]++
		if err := f.validate("386"); err == nil {
			t.Errorf("native ret immediate for service %d accepted", i)
		}
	}
}

func TestValidateDirectSyscallsResidentLayout(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*directSyscallFixture)
	}{
		{name: "missing descriptor table", mutate: func(f *directSyscallFixture) { delete(f.values, "churro_syscall_descs") }},
		{name: "missing final entry", mutate: func(f *directSyscallFixture) { delete(f.values, directServices[len(directServices)-1].name) }},
		{name: "unaligned descriptor table", mutate: func(f *directSyscallFixture) { f.values["churro_syscall_descs"]++ }},
		{name: "descriptor table crosses config", mutate: func(f *directSyscallFixture) { f.values["churro_syscall_descs"] = f.first + f.config - 143 }},
		{name: "descriptor table encrypted", mutate: func(f *directSyscallFixture) { f.values["churro_syscall_descs"] = f.values["churro_hash_start"] }},
		{name: "stub encrypted", mutate: func(f *directSyscallFixture) { f.values[directServices[0].name] = f.values["churro_main_start"] }},
		{name: "stub crosses config", mutate: func(f *directSyscallFixture) { f.values[directServices[0].name] = f.first + f.config - 7 }},
		{name: "overlapping stubs", mutate: func(f *directSyscallFixture) {
			f.values[directServices[1].name] = f.values[directServices[0].name]
			rva := f.values[directServices[1].name] - f.first
			copy(f.blob[rva:rva+8], f.blob[0x100:0x108])
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := makeDirectSyscallFixture("arm64")
			test.mutate(&f)
			if err := f.validate("arm64"); err == nil {
				t.Fatal("invalid resident layout accepted")
			}
		})
	}
}

func TestCOFFPICFeatureRequirement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "feature.o")
	for _, test := range []struct {
		features int
		required bool
		valid    bool
	}{
		{features: 0, required: true, valid: false},
		{features: 0, required: false, valid: true},
		{features: 1, required: true, valid: true},
		{features: 1, required: false, valid: true},
		{features: 2, required: false, valid: false},
	} {
		// debug/pe probes a 96-byte DOS header even for a COFF object.
		raw := make([]byte, 96+test.features*18)
		binary.LittleEndian.PutUint16(raw, pe.IMAGE_FILE_MACHINE_AMD64)
		binary.LittleEndian.PutUint32(raw[8:], 20)
		binary.LittleEndian.PutUint32(raw[12:], uint32(test.features))
		for i := 0; i < test.features; i++ {
			symbol := raw[20+i*18:]
			copy(symbol, "@feat.00")
			binary.LittleEndian.PutUint16(symbol[12:], ^uint16(0))
		}
		binary.LittleEndian.PutUint32(raw[20+test.features*18:], 4)
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		err := verifyCOFFPIC(path, pe.IMAGE_FILE_MACHINE_AMD64, test.required)
		if (err == nil) != test.valid {
			t.Errorf("features=%d required=%t: %v", test.features, test.required, err)
		}
	}
}
