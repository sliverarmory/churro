package main

import (
	"debug/pe"
	"encoding/binary"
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
