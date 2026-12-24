// genstage0 reproducibly builds and verifies all embedded Windows loader images.
package main

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

type buildTarget struct {
	arch    string
	triple  string
	machine elf.Machine
}

type manifest struct {
	Version  int                 `json:"version"`
	Compiler string              `json:"compiler"`
	Sources  map[string]string   `json:"sources"`
	Blobs    map[string]blobInfo `json:"blobs"`
}

type blobInfo struct {
	Architecture string `json:"architecture"`
	Size         int    `json:"size"`
	SHA256       string `json:"sha256"`
}

func main() {
	zig := flag.String("zig", "zig", "Zig executable")
	out := flag.String("out", "internal/stage0", "Output directory")
	src := flag.String("src", "internal/stage0", "Source directory")
	versionFile := flag.String("zig-version-file", ".zig-version", "Pinned Zig version file")
	flag.Parse()
	if err := generate(*zig, *src, *out, *versionFile); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func generate(zig, src, out, versionFile string) error {
	pin, err := os.ReadFile(versionFile)
	if err != nil {
		return err
	}
	version, err := exec.Command(zig, "version").Output()
	if err != nil {
		return fmt.Errorf("zig version: %w", err)
	}
	if strings.TrimSpace(string(pin)) == "" || strings.TrimSpace(string(version)) != strings.TrimSpace(string(pin)) {
		return fmt.Errorf("Zig %s is required; found %s", strings.TrimSpace(string(pin)), strings.TrimSpace(string(version)))
	}
	tmp, err := os.MkdirTemp("", "churro-stage0-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	m := manifest{Version: 1, Compiler: "zig " + strings.TrimSpace(string(version)), Sources: map[string]string{}, Blobs: map[string]blobInfo{}}
	files := map[string][]byte{}
	for _, name := range []string{"stage0.c", "linker.ld", "genstage0/main.go"} {
		data, err := os.ReadFile(filepath.Join(src, name))
		if err != nil {
			return err
		}
		m.Sources[name] = digest(data)
	}
	var sums strings.Builder
	for _, target := range []buildTarget{
		{"386", "x86-linux-gnu", elf.EM_386},
		{"amd64", "x86_64-linux-gnu", elf.EM_X86_64},
		{"arm64", "aarch64-linux-gnu", elf.EM_AARCH64},
	} {
		name := "stage0_windows_" + target.arch + ".bin"
		elfPath := filepath.Join(tmp, target.arch+".elf")
		objectPath := filepath.Join(tmp, target.arch+".o")
		args := []string{"cc", "-target", target.triple, "-Os", "-ffreestanding", "-c", "-fPIC", "-g",
			"-fno-builtin", "-fno-stack-protector", "-fno-sanitize=all", "-fno-jump-tables", "-fno-vectorize", "-fno-slp-vectorize",
			"-fno-asynchronous-unwind-tables", "-fno-unwind-tables", "-ffunction-sections", "-fdata-sections", "-fvisibility=hidden",
			"-Wall", "-Wextra", "-Werror", "-o", objectPath, filepath.Join(src, "stage0.c")}
		if target.arch == "arm64" {
			// Zig appends its CPU features after clang's -ffixed-x18 handling.
			// Without the explicit feature, a later -reserve-x18 silently cancels
			// +reserve-x18 and the register allocator overwrites Windows' TEB.
			args = append(args, "-mcmodel=tiny", "-ffixed-x18", "-mcpu=generic+reserve_x18")
		} else {
			args = append(args, "-mno-red-zone")
		}
		cmd := exec.Command(zig, args...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("build Windows/%s: %w", target.arch, err)
		}
		if err := verifyPIC(objectPath, target.machine); err != nil {
			return fmt.Errorf("PIC Windows/%s: %w", target.arch, err)
		}
		if target.arch == "arm64" {
			// Audit actual generated instructions, not just the command-line
			// intention. This catches target-feature overrides in Zig/LLVM.
			assemblyPath := filepath.Join(tmp, "arm64.s")
			assemblyArgs := append([]string(nil), args...)
			for i, arg := range assemblyArgs {
				if arg == "-c" {
					assemblyArgs[i] = "-S"
				}
				if arg == objectPath {
					assemblyArgs[i] = assemblyPath
				}
			}
			// zig cc internally adds -c even for -S; suppress that driver's
			// unused-argument warning without suppressing other diagnostics.
			assemblyArgs = append(assemblyArgs, "-Wno-unused-command-line-argument")
			cmd = exec.Command(zig, assemblyArgs...)
			cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
			if err := cmd.Run(); err != nil {
				return fmt.Errorf("audit ARM64 assembly: %w", err)
			}
			assembly, err := os.ReadFile(assemblyPath)
			if err != nil {
				return err
			}
			if err := verifyARM64PlatformRegister(string(assembly)); err != nil {
				return err
			}
		}
		cmd = exec.Command(zig, "cc", "-target", target.triple, "-nostdlib", "-static", "-g",
			"-Wl,--build-id=none", "-Wl,--no-undefined", "-Wl,--gc-sections", "-Wl,-no-pie", "-Wl,-e,churro_start",
			"-Wl,-T,"+filepath.Join(src, "linker.ld"), "-o", elfPath, objectPath)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("link Windows/%s: %w", target.arch, err)
		}
		blob, err := extract(elfPath, target.machine)
		if err != nil {
			return fmt.Errorf("validate Windows/%s: %w", target.arch, err)
		}
		files[name] = blob
		hash := digest(blob)
		m.Blobs[name] = blobInfo{Architecture: target.arch, Size: len(blob), SHA256: hash}
		fmt.Fprintf(&sums, "%s  %s\n", hash, name)
		fmt.Printf("%s: %d bytes, SHA256 %s\n", name, len(blob), hash)
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	files["provenance.json"] = append(data, '\n')
	files["SHA256SUMS"] = []byte(sums.String())
	// Do not touch the checked-in build inputs until every architecture has
	// compiled and passed layout/relocation validation.
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(out, name), data, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// Windows owns x18 (including its w18 alias). The only permissible reference is
// the explicit TEB->PEB read. Register mentions in comments/debug directives do
// not represent instructions. Requiring the read also detects an empty audit.
func verifyARM64PlatformRegister(assembly string) error {
	register := regexp.MustCompile(`\b[wx]18\b`)
	pebRead := regexp.MustCompile(`^ldr\s+x([0-9]+),\s*\[x18,\s*#(?:96|0x60)\]$`)
	reads := 0
	for number, line := range strings.Split(assembly, "\n") {
		line = strings.TrimSpace(strings.SplitN(line, "//", 2)[0])
		if line == "" || strings.HasPrefix(line, ".") || !register.MatchString(line) {
			continue
		}
		match := pebRead.FindStringSubmatch(line)
		if match == nil || match[1] == "18" {
			return fmt.Errorf("ARM64 compiler used Windows' x18 platform register at assembly line %d: %s", number+1, line)
		}
		reads++
	}
	if reads == 0 {
		return fmt.Errorf("ARM64 assembly contains no TEB/PEB platform-register read")
	}
	return nil
}

// Link-time relocation absence alone is insufficient: a static linker can
// resolve absolute addresses to the original image base. Reject them in the
// compiler's object before linking, including pointers hidden in rodata/GOT.
func verifyPIC(path string, machine elf.Machine) error {
	f, err := elf.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	for _, section := range f.Sections {
		if section.Type != elf.SHT_REL && section.Type != elf.SHT_RELA {
			continue
		}
		if int(section.Info) >= len(f.Sections) {
			return fmt.Errorf("invalid relocation target")
		}
		if f.Sections[section.Info].Flags&elf.SHF_ALLOC == 0 {
			continue
		}
		data, err := section.Data()
		if err != nil {
			return err
		}
		if section.Entsize == 0 || uint64(len(data))%section.Entsize != 0 {
			return fmt.Errorf("invalid relocations")
		}
		for pos := uint64(0); pos < uint64(len(data)); pos += section.Entsize {
			var typ uint32
			if f.Class == elf.ELFCLASS32 {
				typ = f.ByteOrder.Uint32(data[pos+4:]) & 255
			} else {
				typ = uint32(f.ByteOrder.Uint64(data[pos+8:]))
			}
			allowed := false
			switch machine {
			case elf.EM_386:
				allowed = typ == uint32(elf.R_386_PC32) || typ == uint32(elf.R_386_PLT32) || typ == uint32(elf.R_386_GOTOFF) || typ == uint32(elf.R_386_GOTPC)
			case elf.EM_X86_64:
				allowed = typ == uint32(elf.R_X86_64_PC32) || typ == uint32(elf.R_X86_64_PLT32)
			case elf.EM_AARCH64:
				allowed = typ == uint32(elf.R_AARCH64_ADR_PREL_LO21) || typ == uint32(elf.R_AARCH64_CALL26) || typ == uint32(elf.R_AARCH64_JUMP26) || typ == uint32(elf.R_AARCH64_LD_PREL_LO19) || typ == uint32(elf.R_AARCH64_PREL32)
			}
			if !allowed {
				return fmt.Errorf("non-PC-relative relocation type %d in %s", typ, section.Name)
			}
		}
	}
	return nil
}

func extract(path string, machine elf.Machine) ([]byte, error) {
	f, err := elf.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if f.Machine != machine {
		return nil, fmt.Errorf("unexpected machine %s", f.Machine)
	}
	text := f.Section(".text")
	if text == nil || f.Entry != text.Addr {
		return nil, fmt.Errorf("entry must begin .text")
	}
	for _, section := range f.Sections {
		if section.Size == 0 {
			continue
		}
		if section.Type == elf.SHT_REL || section.Type == elf.SHT_RELA || section.Type == elf.SectionType(19) || section.Type == elf.SHT_DYNAMIC {
			return nil, fmt.Errorf("unsupported relocation/dynamic section %s", section.Name)
		}
		if section.Flags&elf.SHF_ALLOC != 0 && section != text {
			return nil, fmt.Errorf("allocated section outside blob: %s", section.Name)
		}
	}
	symbols, err := f.Symbols()
	if err != nil {
		return nil, err
	}
	var start, config, payload bool
	for _, symbol := range symbols {
		if symbol.Section == elf.SHN_UNDEF && symbol.Name != "" {
			return nil, fmt.Errorf("undefined symbol %s", symbol.Name)
		}
		if symbol.Name == "churro_start" {
			start = symbol.Value == text.Addr
		}
		if symbol.Name == "config" {
			config = symbol.Value+symbol.Size == text.Addr+text.Size && symbol.Size == 168
		}
		if symbol.Name == "churro_payload" {
			payload = symbol.Value == text.Addr+text.Size
		}
	}
	if !start || !config || !payload {
		return nil, fmt.Errorf("entry/config/payload symbol layout is invalid")
	}
	data, err := text.Data()
	if err != nil {
		return nil, err
	}
	if len(data) < 168 {
		return nil, fmt.Errorf("empty loader")
	}
	header := data[len(data)-168:]
	if !bytes.Equal(header[:8], []byte("CHURRO01")) || binary.LittleEndian.Uint32(header[8:12]) != 2 || !bytes.Equal(header[12:], make([]byte, 156)) {
		return nil, fmt.Errorf("trailing config is not the unpatched CHURRO01 descriptor")
	}
	return data, nil
}

func digest(data []byte) string {
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}
