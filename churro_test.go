package churro

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/sliverarmory/churro/internal/aplib"
	"github.com/sliverarmory/churro/internal/stage0"
)

func TestDLLToShellcode(t *testing.T) {
	for _, arch := range []string{"386", "amd64", "arm64"} {
		for _, compress := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/compress=%t", arch, compress), func(t *testing.T) {
				f := newTestDLL(arch)
				original := bytes.Clone(f.b)
				loader, err := stage0.Blob(arch)
				if err != nil {
					t.Fatal(err)
				}
				loaderBefore := bytes.Clone(loader)
				got, err := DLLToShellcode(f.b, Options{Compress: compress})
				if err != nil {
					t.Fatal(err)
				}
				if len(loader) < stage0.ConfigSize || len(got) <= len(loader) {
					t.Fatalf("invalid output dimensions: loader=%d output=%d", len(loader), len(got))
				}
				if !bytes.Equal(got[:len(loader)-stage0.ConfigSize], loader[:len(loader)-stage0.ConfigSize]) {
					t.Fatal("output does not use the loader for the DLL's architecture")
				}
				h := got[len(loader)-stage0.ConfigSize : len(loader)]
				flags := uint32(0)
				if compress {
					flags = 1
				}
				if string(h[:8]) != "CHURRO01" {
					t.Fatalf("wrong loader configuration signature: %q", h[:8])
				}
				for _, field := range []struct {
					name string
					off  int
					want uint32
				}{
					{"version", 8, 2}, {"flags", 12, flags},
					{"payload length", 16, uint32(len(got) - len(loader))},
					{"DLL length", 20, uint32(len(f.b))},
					{"default entry RVA", 24, 0x1000}, {"reserved", 28, 0},
				} {
					if v := binary.LittleEndian.Uint32(h[field.off:]); v != field.want {
						t.Errorf("%s = %#x; want %#x", field.name, v, field.want)
					}
				}
				for i := 0; i < 17; i++ {
					if binary.LittleEndian.Uint64(h[80+i*8:]) == 0 {
						t.Errorf("bootstrap hash %d was not patched", i)
					}
				}
				if gotLen := binary.LittleEndian.Uint64(h[72:]); gotLen != uint64(len(loader)) {
					t.Errorf("decoded loader length = %d; want %d", gotLen, len(loader))
				}
				payload := got[len(loader):]
				if compress {
					payload, err = aplib.DepackSafe(payload)
					if err != nil {
						t.Fatalf("invalid compressed payload: %v", err)
					}
				}
				if !bytes.Equal(payload, original) {
					t.Fatal("embedded DLL differs from caller's input")
				}
				if !bytes.Equal(f.b, original) || !bytes.Equal(loader, loaderBefore) {
					t.Fatal("conversion modified shared loader or caller input")
				}
			})
		}
	}
}

func TestDLLToShellcodeRandomized(t *testing.T) {
	for _, arch := range []string{"386", "amd64", "arm64"} {
		for _, compress := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/compress=%t", arch, compress), func(t *testing.T) {
				f := newTestDLL(arch)
				before := bytes.Clone(f.b)
				plain, err := DLLToShellcode(f.b, Options{Compress: compress})
				if err != nil {
					t.Fatal(err)
				}
				options := Options{Compress: compress, Randomize: true, Seed: 42, DirectSyscalls: true}
				first, err := DLLToShellcode(f.b, options)
				if err != nil {
					t.Fatal(err)
				}
				second, err := DLLToShellcode(f.b, options)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(first, second) {
					t.Fatal("seeded output is not reproducible")
				}
				if len(first) != len(plain)+stage0.DecoderSize {
					t.Fatalf("randomized output is %d bytes; want %d", len(first), len(plain)+stage0.DecoderSize)
				}
				if bytes.Equal(first[:stage0.DecoderSize], plain[:stage0.DecoderSize]) {
					t.Fatal("randomization did not change the decoder")
				}
				loader, err := stage0.Blob(arch)
				if err != nil {
					t.Fatal(err)
				}
				if bytes.Equal(first[stage0.DecoderSize:stage0.DecoderSize+64], loader[:64]) {
					t.Fatal("randomization did not encrypt the loader")
				}
				options.Seed++
				third, err := DLLToShellcode(f.b, options)
				if err != nil {
					t.Fatal(err)
				}
				if bytes.Equal(first, third) {
					t.Fatal("changing the seed did not change output")
				}
				if !bytes.Equal(f.b, before) {
					t.Fatal("randomized conversion modified its input")
				}
			})
		}
	}
	f := newTestDLL("amd64")
	if out, err := DLLToShellcode(f.b, Options{Seed: 1}); err == nil || out != nil {
		t.Fatal("seed without randomization was accepted")
	}
}

func TestDLLToShellcodeRuntimeProfiles(t *testing.T) {
	f := newTestDLL("amd64")
	loader, err := stage0.Blob("amd64")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		options Options
		flags   uint32
		path    string
	}{
		{"headers", Options{HeaderOverwrite: true}, 4, ""},
		{"decoy", Options{DecoyPath: `C:\Windows\System32\mshtml.dll`, HeaderOverwrite: true}, 12, `C:\Windows\System32\mshtml.dll`},
		{"native", Options{NativePath: `C:\fixtures\library.dll`}, 16, `C:\fixtures\library.dll`},
		{"sections", Options{SectionEncrypt: true}, 32, ""},
		{"scrub", Options{ScrubMetadata: true}, 128, ""},
		{"unload", Options{UnloadSupport: true}, 64, ""},
		{"keep image", Options{UnloadSupport: true, KeepImage: true}, 320, ""},
		{"direct syscalls", Options{DirectSyscalls: true}, 0x200, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := DLLToShellcode(f.b, tc.options)
			if err != nil {
				t.Fatal(err)
			}
			header := out[len(loader)-stage0.ConfigSize : len(loader)]
			if got := binary.LittleEndian.Uint32(header[12:]); got != tc.flags {
				t.Fatalf("flags = %#x, want %#x", got, tc.flags)
			}
			if got := string(header[216 : 216+len(tc.path)]); got != tc.path {
				t.Fatalf("path = %q, want %q", got, tc.path)
			}
			if got := binary.LittleEndian.Uint32(header[28:]); (got != 0) != tc.options.UnloadSupport {
				t.Fatalf("unload RVA = %#x, support = %v", got, tc.options.UnloadSupport)
			}
			wantHeader := bytes.Clone(header)
			if err := stage0.PatchHashes(wantHeader, 0); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(header, wantHeader) {
				t.Fatal("hashes do not match the descriptor's direct-syscall profile")
			}
		})
	}
	for _, options := range []Options{
		{DecoyPath: `C:\Windows\System32\mshtml.dll`, NativePath: `C:\fixtures\library.dll`},
		{DecoyPath: "bad\x00path"},
		{NativePath: strings.Repeat("x", 260)},
		{KeepImage: true},
	} {
		if out, err := DLLToShellcode(f.b, options); err == nil || out != nil {
			t.Errorf("invalid runtime options %+v produced output", options)
		}
	}
}

func TestDLLToShellcodeEntrySelection(t *testing.T) {
	f := newTestDLL("amd64")
	loader, err := stage0.Blob("amd64")
	if err != nil {
		t.Fatal(err)
	}
	for _, compress := range []bool{false, true} {
		got, err := DLLToShellcode(f.b, Options{Entry: "Other", Compress: compress})
		if err != nil {
			t.Fatal(err)
		}
		if entry := binary.LittleEndian.Uint32(got[len(loader)-stage0.ConfigSize+24:]); entry != 0x1004 {
			t.Errorf("custom entry RVA = %#x; want %#x", entry, 0x1004)
		}
	}
	for _, entry := range []string{"Missing", "startw", "_StartW", "StartW\x00ignored", strings.Repeat("x", 256)} {
		if b, err := DLLToShellcode(f.b, Options{Entry: entry}); err == nil || b != nil {
			t.Errorf("entry %q: output=%d bytes, err=%v; want nil output and error", entry, len(b), err)
		}
	}
	t.Run("maximum entry name length", func(t *testing.T) {
		longName := strings.Repeat("x", 255)
		f := newTestDLL("amd64")
		copy(f.b[0x680:], longName+"\x00")
		if _, err := DLLToShellcode(f.b, Options{Entry: longName}); err != nil {
			t.Fatalf("valid 255-byte export name rejected: %v", err)
		}
	})
}

func TestDLLToShellcodeRejectsInvalidInputs(t *testing.T) {
	for _, input := range [][]byte{nil, {}, []byte("MZ"), bytes.Repeat([]byte{0xff}, 128)} {
		for _, compress := range []bool{false, true} {
			if b, err := DLLToShellcode(input, Options{Compress: compress}); err == nil || b != nil {
				t.Errorf("invalid DLL produced %d bytes, err=%v", len(b), err)
			}
		}
	}
	for _, target := range []uint32{0, 0x20a0, 0x2200} {
		f := newTestDLL("amd64")
		f.put32(0x640, target)
		if b, err := DLLToShellcode(f.b, Options{}); err == nil || b != nil {
			t.Errorf("invalid/forwarded export RVA %#x produced %d bytes, err=%v", target, len(b), err)
		}
	}
}

func TestDLLToShellcodeOutputOwnership(t *testing.T) {
	f := newTestDLL("amd64")
	before := bytes.Clone(f.b)
	first, err := DLLToShellcode(f.b, Options{})
	if err != nil {
		t.Fatal(err)
	}
	want := bytes.Clone(first)
	clear(first)
	second, err := DLLToShellcode(f.b, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(second, want) || !bytes.Equal(f.b, before) {
		t.Fatal("mutating a returned buffer changed another conversion or the input")
	}
	clear(f.b)
	if !bytes.Equal(second, want) {
		t.Fatal("output aliases caller input")
	}
}

func TestDLLToShellcodeConcurrent(t *testing.T) {
	var wg sync.WaitGroup
	for _, arch := range []string{"386", "amd64", "arm64"} {
		f := newTestDLL(arch)
		for _, compress := range []bool{false, true} {
			options := Options{Entry: "Other", Compress: compress}
			want, err := DLLToShellcode(f.b, options)
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 8; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					got, err := DLLToShellcode(f.b, options)
					if err != nil || !bytes.Equal(got, want) {
						t.Errorf("concurrent %s conversion (compress=%t): %v, equal=%t", arch, compress, err, bytes.Equal(got, want))
					}
				}()
			}
		}
	}
	wg.Wait()
}

func FuzzDLLToShellcode(f *testing.F) {
	f.Add([]byte{}, "StartW")
	for _, arch := range []string{"386", "amd64", "arm64"} {
		f.Add(newTestDLL(arch).b, "StartW")
		f.Add(newTestDLL(arch).b, "Other")
	}
	f.Fuzz(func(t *testing.T, data []byte, entry string) {
		if len(data) > 64<<10 || len(entry) > 1024 {
			t.Skip()
		}
		before := bytes.Clone(data)
		out, err := DLLToShellcode(data, Options{Entry: entry})
		if err != nil && out != nil {
			t.Fatal("error returned a partial output")
		}
		if err == nil && len(out) <= len(data) {
			t.Fatal("successful uncompressed output omitted the loader or DLL")
		}
		if !bytes.Equal(data, before) {
			t.Fatal("conversion changed input")
		}
	})
}
