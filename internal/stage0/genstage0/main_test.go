package main

import "testing"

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
