package stage0

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/sliverarmory/churro/internal/aplib"
)

func TestEmbeddedLayoutAndProvenance(t *testing.T) {
	var m struct {
		Compiler string            `json:"compiler"`
		Sources  map[string]string `json:"sources"`
		Blobs    map[string]struct {
			Architecture string `json:"architecture"`
			Size         int    `json:"size"`
			SHA256       string `json:"sha256"`
		} `json:"blobs"`
	}
	data, err := os.ReadFile("provenance.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	pin, err := os.ReadFile("../../.zig-version")
	if err != nil {
		t.Fatal(err)
	}
	if m.Compiler != "zig "+strings.TrimSpace(string(pin)) {
		t.Fatalf("compiler provenance differs from pin: %s", m.Compiler)
	}
	if len(m.Sources) != 6 || len(m.Blobs) != 3 {
		t.Fatal("incomplete provenance")
	}
	for name, hash := range m.Sources {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		actual := sha256.Sum256(data)
		if hex.EncodeToString(actual[:]) != hash {
			t.Fatalf("source %s differs from embedded loader provenance; run go generate ./...", name)
		}
	}
	for _, arch := range []string{"386", "amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) {
			data, err := Blob(arch)
			if err != nil {
				t.Fatal(err)
			}
			if len(data) <= ConfigSize {
				t.Fatal("empty executable image")
			}
			header := data[len(data)-ConfigSize:]
			if string(header[:8]) != "CHURRO01" || binary.LittleEndian.Uint32(header[8:]) != 2 || !bytes.Equal(header[12:], make([]byte, 468)) {
				t.Fatal("invalid trailing config")
			}
			info, ok := m.Blobs["stage0_windows_"+arch+".bin"]
			hash := sha256.Sum256(data)
			if !ok || info.Architecture != arch || info.Size != len(data) || info.SHA256 != hex.EncodeToString(hash[:]) {
				t.Fatal("blob provenance mismatch")
			}
			data[len(data)-1] ^= 255
			again, _ := Blob(arch)
			if again[len(again)-1] != 0 {
				t.Fatal("Blob exposes mutable shared embed data")
			}
		})
	}
	if _, err := Blob("arm"); err == nil {
		t.Fatal("unsupported architecture accepted")
	}
}

func TestSectionEncryptionAndUnloadLayout(t *testing.T) {
	keys := [4]byte{0x11, 0, 0x45, 0x67}
	for _, arch := range []string{"386", "amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) {
			loader, err := Blob(arch)
			if err != nil {
				t.Fatal(err)
			}
			plain := append([]byte(nil), loader...)
			copy(plain[len(plain)-4:], keys[:])
			if err := EncryptSections(arch, loader, keys); err != nil {
				t.Fatal(err)
			}
			layout := layouts.Architectures[arch]
			unloadRVA, err := UnloadRVA(arch)
			if err != nil {
				t.Fatal(err)
			}
			if len(layout.Sections) != 4 || layout.ChurroUnloadRVA == nil || *layout.ChurroUnloadRVA != unloadRVA {
				t.Fatalf("invalid embedded layout: %+v", layout)
			}
			for i, section := range layout.Sections {
				for at := section.Start; at < section.End; at++ {
					if loader[at] != plain[at]^keys[i] {
						t.Fatalf("%s byte %#x was not encrypted", section.Name, at)
					}
				}
			}
			if err := EncryptSections(arch, loader, keys); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(loader, plain) {
				t.Fatal("second encryption pass did not restore the plaintext loader")
			}
		})
	}
	if err := EncryptSections("arm", nil, keys); err == nil {
		t.Fatal("unsupported architecture accepted")
	}
	if err := EncryptSections("amd64", make([]byte, ConfigSize-1), keys); err == nil {
		t.Fatal("short loader accepted")
	}
}

func TestNativeAP32Decoder(t *testing.T) {
	zig, err := exec.LookPath("zig")
	if err != nil {
		t.Skip("Zig unavailable; C decoder validation requires the pinned compiler")
	}
	pin, err := os.ReadFile("../../.zig-version")
	if err != nil {
		t.Fatal(err)
	}
	version, err := exec.Command(zig, "version").Output()
	if err != nil || !bytes.Equal(bytes.TrimSpace(version), bytes.TrimSpace(pin)) {
		t.Skip("pinned Zig unavailable")
	}
	work := t.TempDir()
	program := filepath.Join(work, "decoder")
	if os.PathSeparator == '\\' {
		program += ".exe"
	}
	cmd := exec.Command(zig, "cc", "-O2", "-fno-builtin", "-fno-stack-protector", "-o", program, "testdata/decoder.c")
	cmd.Env = os.Environ()
	for _, name := range []string{"ZIG_GLOBAL_CACHE_DIR", "ZIG_LOCAL_CACHE_DIR"} {
		if os.Getenv(name) == "" {
			cmd.Env = append(cmd.Env, name+"="+filepath.Join(work, "zig-cache"))
		}
	}
	if data, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("compile decoder: %v\n%s", err, data)
	}
	if data, err := exec.Command(program, "-test", "unused", "unused").CombinedOutput(); err != nil {
		t.Fatalf("native crypto self-test: %v\n%s", err, data)
	}
	cases := [][]byte{[]byte("a"), []byte("hello world"), bytes.Repeat([]byte{0}, 8192), bytes.Repeat([]byte("abracadabra"), 8192)}
	random := make([]byte, 8192)
	var seed uint32 = 0x12345678
	for i := range random {
		seed ^= seed << 13
		seed ^= seed >> 17
		seed ^= seed << 5
		random[i] = byte(seed)
	}
	cases = append(cases, random)
	run := func(t *testing.T, packed []byte, expected []byte, success bool) {
		t.Helper()
		input, output := filepath.Join(work, "input.ap32"), filepath.Join(work, "output.bin")
		if err := os.WriteFile(input, packed, 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(program, input, output, strconv.Itoa(len(expected)))
		data, err := cmd.CombinedOutput()
		if success {
			if err != nil {
				t.Fatalf("decode: %v %s", err, data)
			}
			actual, err := os.ReadFile(output)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(actual, expected) {
				t.Fatal("C decoder differs from original input")
			}
		} else if status, ok := err.(*exec.ExitError); !ok || status.ExitCode() != 1 {
			t.Fatalf("expected clean corruption rejection (exit 1), got %v %s", err, data)
		}
	}
	for i, original := range cases {
		t.Run(fmt.Sprintf("roundtrip_%d", i), func(t *testing.T) {
			packed, err := aplib.PackSafe(original)
			if err != nil {
				t.Fatal(err)
			}
			run(t, packed, original, true)
			for _, offset := range []int{0, 4, 8, 12, 16, 20, len(packed) - 1} {
				broken := append([]byte(nil), packed...)
				broken[offset] ^= 255
				run(t, broken, original, false)
			}
			run(t, packed[:len(packed)-1], original, false)
		})
	}
	t.Run("bounded_malformed_tokens", func(t *testing.T) {
		// Recompute compressed CRC to reach the decoder instead of merely
		// testing its envelope. These streams overflow gamma, underflow the
		// match window, or exhaust the declared output buffer.
		for _, stream := range [][]byte{{'x', 0xff}, {'x', 0xa0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, {'x', 0xd8, 0xff}, {'x', 0, 'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x'}} {
			packed := make([]byte, 24+len(stream))
			copy(packed, "AP32")
			copy(packed[24:], stream)
			binary.LittleEndian.PutUint32(packed[4:], 24)
			binary.LittleEndian.PutUint32(packed[8:], uint32(len(stream)))
			binary.LittleEndian.PutUint32(packed[12:], crc32.ChecksumIEEE(stream))
			binary.LittleEndian.PutUint32(packed[16:], 1)
			binary.LittleEndian.PutUint32(packed[20:], crc32.ChecksumIEEE([]byte{'x'}))
			run(t, packed, []byte{'x'}, false)
		}
	})
}
