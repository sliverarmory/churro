package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sliverarmory/churro"
)

// minimalDLL supplies valid metadata without requiring Zig or a Windows host.
// Nothing in these CLI tests executes the DLL's illustrative machine code.
func minimalDLL() []byte {
	b := make([]byte, 0xc00)
	w16 := func(off int, value uint16) { binary.LittleEndian.PutUint16(b[off:], value) }
	w32 := func(off int, value uint32) { binary.LittleEndian.PutUint32(b[off:], value) }
	copy(b, "MZ")
	w32(60, 0x80)
	copy(b[0x80:], "PE\x00\x00")
	w16(0x84, 0x8664)
	w16(0x86, 3)
	w16(0x94, 240)
	w16(0x96, 0x2002)
	w16(0x98, 0x20b)
	w32(0xa8, 0x1000)
	binary.LittleEndian.PutUint64(b[0xb0:], 0x180000000)
	w32(0xb8, 0x1000)
	w32(0xbc, 0x200)
	w32(0xd0, 0x4000)
	w32(0xd4, 0x400)
	w32(0x104, 16)
	w32(0x108, 0x2000)
	w32(0x10c, 0xc0)
	w32(0x130, 0x3000)
	w32(0x134, 12)
	for i, s := range []struct{ rva, raw, size, flags uint32 }{
		{0x1000, 0x400, 0x200, 0x60000020},
		{0x2000, 0x600, 0x400, 0x40000040},
		{0x3000, 0xa00, 0x200, 0x42000040},
	} {
		off := 0x188 + i*40
		w32(off+8, s.size)
		w32(off+12, s.rva)
		w32(off+16, s.size)
		w32(off+20, s.raw)
		w32(off+36, s.flags)
	}
	b[0x400], b[0x404] = 0xc3, 0xc3
	binary.LittleEndian.PutUint64(b[0x410:], 0x180001000)
	w32(0x610, 1)
	w32(0x614, 2)
	w32(0x618, 2)
	w32(0x61c, 0x2040)
	w32(0x620, 0x2050)
	w32(0x624, 0x2060)
	w32(0x640, 0x1000)
	w32(0x644, 0x1004)
	w32(0x650, 0x2080)
	w32(0x654, 0x2090)
	w16(0x662, 1)
	copy(b[0x680:], "StartW\x00")
	copy(b[0x690:], "Other\x00")
	w32(0xa00, 0x1000)
	w32(0xa04, 12)
	w16(0xa08, 0xa010)
	return b
}

func invoke(args ...string) (string, error) {
	c := command()
	var stdout bytes.Buffer
	c.SetArgs(args)
	c.SetOut(&stdout)
	c.SetErr(&stdout)
	err := c.Execute()
	return stdout.String(), err
}

func writeFile(t *testing.T, path string, contents []byte) {
	t.Helper()
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
}

func assertContents(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("contents of %s changed unexpectedly", path)
	}
}

func assertNoTemporaryFiles(t *testing.T, dir string) {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(dir, ".churro-*.bin"))
	if err != nil || len(matches) != 0 {
		t.Fatalf("leftover temporary outputs: %v, %v", matches, err)
	}
}

func TestCommandWritesRequestedConversion(t *testing.T) {
	for _, tc := range []struct {
		name          string
		flags         []string
		options       churro.Options
		defaultOutput bool
	}{
		{name: "defaults", defaultOutput: true, options: churro.Options{Randomize: true, Seed: 42, HeaderOverwrite: true, SectionEncrypt: true, ScrubMetadata: true, UnloadSupport: true, KeepImage: true, DirectSyscalls: true}},
		{name: "custom entry", flags: []string{"--entry", "Other"}, options: churro.Options{Entry: "Other", Randomize: true, Seed: 42, HeaderOverwrite: true, SectionEncrypt: true, ScrubMetadata: true, UnloadSupport: true, KeepImage: true, DirectSyscalls: true}},
		{name: "compressed", flags: []string{"--compress"}, options: churro.Options{Compress: true, Randomize: true, Seed: 42, HeaderOverwrite: true, SectionEncrypt: true, ScrubMetadata: true, UnloadSupport: true, KeepImage: true, DirectSyscalls: true}},
		{name: "randomization disabled", flags: []string{"--disable-randomize", "--seed", "0"}, options: churro.Options{HeaderOverwrite: true, SectionEncrypt: true, ScrubMetadata: true, UnloadSupport: true, KeepImage: true, DirectSyscalls: true}},
		{name: "header overwrite disabled", flags: []string{"--disable-header-overwrite"}, options: churro.Options{Randomize: true, Seed: 42, SectionEncrypt: true, ScrubMetadata: true, UnloadSupport: true, KeepImage: true, DirectSyscalls: true}},
		{name: "decoy", flags: []string{"--decoy-path", `C:\Windows\System32\mshtml.dll`}, options: churro.Options{DecoyPath: `C:\Windows\System32\mshtml.dll`, Randomize: true, Seed: 42, HeaderOverwrite: true, SectionEncrypt: true, ScrubMetadata: true, UnloadSupport: true, KeepImage: true, DirectSyscalls: true}},
		{name: "native", flags: []string{"--native-path", `C:\fixtures\library.dll`}, options: churro.Options{NativePath: `C:\fixtures\library.dll`, Randomize: true, Seed: 42, HeaderOverwrite: true, SectionEncrypt: true, ScrubMetadata: true, UnloadSupport: true, KeepImage: true, DirectSyscalls: true}},
		{name: "sections disabled", flags: []string{"--disable-section-encrypt"}, options: churro.Options{Randomize: true, Seed: 42, HeaderOverwrite: true, ScrubMetadata: true, UnloadSupport: true, KeepImage: true, DirectSyscalls: true}},
		{name: "scrub disabled", flags: []string{"--disable-scrub-metadata"}, options: churro.Options{Randomize: true, Seed: 42, HeaderOverwrite: true, SectionEncrypt: true, UnloadSupport: true, KeepImage: true, DirectSyscalls: true}},
		{name: "unload disabled", flags: []string{"--disable-unload-support", "--disable-keep-image"}, options: churro.Options{Randomize: true, Seed: 42, HeaderOverwrite: true, SectionEncrypt: true, ScrubMetadata: true, DirectSyscalls: true}},
		{name: "keep image disabled", flags: []string{"--disable-keep-image"}, options: churro.Options{Randomize: true, Seed: 42, HeaderOverwrite: true, SectionEncrypt: true, ScrubMetadata: true, UnloadSupport: true, DirectSyscalls: true}},
		{name: "direct syscalls disabled", flags: []string{"--disable-direct-syscalls"}, options: churro.Options{Randomize: true, Seed: 42, HeaderOverwrite: true, SectionEncrypt: true, ScrubMetadata: true, UnloadSupport: true, KeepImage: true}},
		{name: "all stealth disabled", flags: []string{"--disable-randomize", "--seed", "0", "--disable-header-overwrite", "--disable-section-encrypt", "--disable-scrub-metadata", "--disable-unload-support", "--disable-keep-image", "--disable-direct-syscalls"}},
		{name: "aliases", flags: []string{"--compression", "--call-export", "Other"}, options: churro.Options{Entry: "Other", Compress: true, Randomize: true, Seed: 42, HeaderOverwrite: true, SectionEncrypt: true, ScrubMetadata: true, UnloadSupport: true, KeepImage: true, DirectSyscalls: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			input := filepath.Join(dir, "library with spaces.dll")
			output := filepath.Join(dir, "chosen output.bin")
			dll := minimalDLL()
			writeFile(t, input, dll)
			args := append([]string{"--seed", "42"}, tc.flags...)
			if tc.defaultOutput {
				output = input + ".bin"
			} else {
				args = append(args, "--out", output)
				writeFile(t, output, []byte("old output"))
			}
			stdout, err := invoke(append(args, input)...)
			if err != nil {
				t.Fatal(err)
			}
			want, err := churro.DLLToShellcode(dll, tc.options)
			if err != nil {
				t.Fatalf("invalid fixture: %v", err)
			}
			assertContents(t, output, want)
			assertContents(t, input, dll)
			if !strings.Contains(stdout, "Wrote ") || !strings.Contains(stdout, output) {
				t.Fatalf("missing output confirmation: %q", stdout)
			}
			assertNoTemporaryFiles(t, dir)
		})
	}
}

func TestCommandPreservesOutputOnFailure(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input []byte
		flags []string
	}{
		{"invalid DLL", []byte("not a DLL"), nil},
		{"missing export", minimalDLL(), []string{"--entry", "Missing"}},
		{"invalid entry name", minimalDLL(), []string{"--entry", strings.Repeat("x", 256)}},
		{"invalid compressed input", []byte("MZ"), []string{"--compress"}},
		{"seed without randomization", minimalDLL(), []string{"--disable-randomize", "--seed", "42"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			input, output := filepath.Join(dir, "input.dll"), filepath.Join(dir, "output.bin")
			writeFile(t, input, tc.input)
			previous := []byte("important existing output")
			writeFile(t, output, previous)
			args := append([]string{"--out", output}, tc.flags...)
			if _, err := invoke(append(args, input)...); err == nil {
				t.Fatal("expected conversion failure")
			}
			assertContents(t, output, previous)
			assertContents(t, input, tc.input)
			assertNoTemporaryFiles(t, dir)
		})
	}
}

func TestCommandRefusesSourceOverwrite(t *testing.T) {
	for _, alias := range []string{"same path", "hard link", "symbolic link"} {
		t.Run(alias, func(t *testing.T) {
			dir := t.TempDir()
			input := filepath.Join(dir, "input.dll")
			dll := minimalDLL()
			writeFile(t, input, dll)
			output := input
			if alias != "same path" {
				output = filepath.Join(dir, "alias.bin")
				var err error
				if alias == "hard link" {
					err = os.Link(input, output)
				} else {
					err = os.Symlink(input, output)
				}
				if err != nil {
					t.Skipf("filesystem cannot create %s: %v", alias, err)
				}
			}
			if _, err := invoke("--out", output, input); err == nil || !strings.Contains(err.Error(), "overwrite") {
				t.Fatalf("source overwrite was not rejected: %v", err)
			}
			assertContents(t, input, dll)
			assertContents(t, output, dll)
			assertNoTemporaryFiles(t, dir)
		})
	}
}

func TestCommandCleansTemporaryOutputOnRenameFailure(t *testing.T) {
	dir := t.TempDir()
	input, output := filepath.Join(dir, "input.dll"), filepath.Join(dir, "existing-directory")
	writeFile(t, input, minimalDLL())
	if err := os.Mkdir(output, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(output, "preserve.txt")
	writeFile(t, sentinel, []byte("preserve"))
	if _, err := invoke("--out", output, input); err == nil {
		t.Fatal("expected failure replacing a directory with a file")
	}
	assertContents(t, sentinel, []byte("preserve"))
	assertNoTemporaryFiles(t, dir)
}

func TestCommandRejectsMissingOrNonregularInput(t *testing.T) {
	dir := t.TempDir()
	for _, input := range []string{filepath.Join(dir, "missing.dll"), dir} {
		if _, err := invoke(input); err == nil {
			t.Errorf("accepted missing or nonregular input %s", input)
		}
		if _, err := os.Stat(input + ".bin"); !os.IsNotExist(err) {
			t.Errorf("failure created an output: %v", err)
		}
	}
	for _, args := range [][]string{nil, {"one.dll", "two.dll"}} {
		if _, err := invoke(args...); err == nil {
			t.Errorf("accepted wrong argument count: %v", args)
		}
	}
}

func TestCommandRejectsOversizedFileBeforeReading(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "oversized.dll")
	f, err := os.Create(input)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate((256 << 20) + 1); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := invoke(input); err == nil || !strings.Contains(err.Error(), "exceeds 256 MiB") {
		t.Fatalf("oversized input did not fail at the size limit: %v", err)
	}
	if _, err := os.Stat(input + ".bin"); !os.IsNotExist(err) {
		t.Errorf("failure created an output: %v", err)
	}
}
