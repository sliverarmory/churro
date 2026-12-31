// genstage0 reproducibly builds and verifies all embedded Windows loader images.
package main

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"debug/pe"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type buildTarget struct {
	arch      string
	triple    string
	machine   elf.Machine
	peMachine uint16
	coff      bool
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

type layoutFile struct {
	Version       int                           `json:"version"`
	Architectures map[string]architectureLayout `json:"architectures"`
}

type architectureLayout struct {
	Sections        []sectionLayout `json:"sections"`
	ChurroUnloadRVA *uint32         `json:"churro_unload_rva,omitempty"`
}

type sectionLayout struct {
	Name  string `json:"name"`
	Start uint32 `json:"start"`
	End   uint32 `json:"end"`
}

var encryptedGroups = [...]string{"HASH", "CIPHER", "DEPACK", "MAIN"}

type directService struct {
	name     string
	argBytes uint16
}

var directServices = [...]directService{
	{name: "churro_sc_alloc", argBytes: 24},
	{name: "churro_sc_free", argBytes: 16},
	{name: "churro_sc_protect", argBytes: 20},
	{name: "churro_sc_flush", argBytes: 12},
	{name: "churro_sc_open", argBytes: 24},
	{name: "churro_sc_close", argBytes: 4},
	{name: "churro_sc_create_section", argBytes: 28},
	{name: "churro_sc_map_view", argBytes: 40},
	{name: "churro_sc_unmap_view", argBytes: 8},
}

const directDescriptorSize = 4 * 4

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
	layouts := layoutFile{Version: 1, Architectures: map[string]architectureLayout{}}
	files := map[string][]byte{}
	for _, name := range []string{"stage0.c", "linker.ld", "genstage0/main.go", "unwind_begin.S", "unwind_end.S", "syscalls.S"} {
		data, err := os.ReadFile(filepath.Join(src, name))
		if err != nil {
			return err
		}
		m.Sources[name] = digest(data)
	}
	var sums strings.Builder
	for _, target := range []buildTarget{
		{arch: "386", triple: "x86-linux-gnu", machine: elf.EM_386},
		{arch: "amd64", triple: "x86_64-windows-gnu", machine: elf.EM_X86_64, peMachine: pe.IMAGE_FILE_MACHINE_AMD64, coff: true},
		{arch: "arm64", triple: "aarch64-windows-gnu", machine: elf.EM_AARCH64, peMachine: pe.IMAGE_FILE_MACHINE_ARM64, coff: true},
	} {
		name := "stage0_windows_" + target.arch + ".bin"
		elfPath := filepath.Join(tmp, target.arch+".elf")
		objectPath := filepath.Join(tmp, target.arch+".o")
		syscallPath := filepath.Join(tmp, target.arch+"-syscalls.o")
		args := []string{"cc", "-target", target.triple, "-Os", "-ffreestanding", "-c", "-fPIC",
			"-fno-builtin", "-fno-stack-protector", "-fno-sanitize=all", "-fno-jump-tables", "-fno-vectorize", "-fno-slp-vectorize",
			"-ffunction-sections", "-fdata-sections", "-fvisibility=hidden",
			"-Wall", "-Wextra", "-Werror", "-o", objectPath, filepath.Join(src, "stage0.c")}
		if target.coff {
			args = append(args, "-funwind-tables")
		} else {
			args = append(args, "-g", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables")
		}
		if target.arch == "arm64" {
			// Zig appends its CPU features after clang's -ffixed-x18 handling.
			// Without the explicit feature, a later -reserve-x18 silently cancels
			// +reserve-x18 and the register allocator overwrites Windows' TEB.
			if !target.coff {
				args = append(args, "-mcmodel=tiny")
			}
			args = append(args, "-ffixed-x18", "-mcpu=generic+reserve_x18")
		} else {
			args = append(args, "-mno-red-zone")
		}
		compileArgs := args
		if target.coff {
			// CodeView records the object path in addition to the source path.
			// A stable basename keeps the PDB GUID and .buildid reproducible.
			compileArgs = append([]string(nil), args...)
			for i, arg := range compileArgs {
				if arg == objectPath {
					compileArgs[i] = filepath.Base(objectPath)
				} else if arg == filepath.Join(src, "stage0.c") {
					compileArgs[i], err = filepath.Abs(arg)
					if err != nil {
						return err
					}
				}
			}
		}
		cmd := exec.Command(zig, compileArgs...)
		if target.coff {
			cmd.Dir = tmp
		}
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("build Windows/%s: %w", target.arch, err)
		}
		cmd = exec.Command(zig, "cc", "-target", target.triple, "-ffreestanding", "-c", "-o", syscallPath, filepath.Join(src, "syscalls.S"))
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("assemble Windows/%s syscalls.S: %w", target.arch, err)
		}
		if target.coff {
			if err := verifyCOFFPIC(objectPath, target.peMachine); err != nil {
				return fmt.Errorf("PIC Windows/%s: %w", target.arch, err)
			}
			if err := verifyCOFFPIC(syscallPath, target.peMachine, false); err != nil {
				return fmt.Errorf("PIC Windows/%s syscalls.S: %w", target.arch, err)
			}
		} else {
			if err := verifyPIC(objectPath, target.machine); err != nil {
				return fmt.Errorf("PIC Windows/%s: %w", target.arch, err)
			}
			if err := verifyPIC(syscallPath, target.machine); err != nil {
				return fmt.Errorf("PIC Windows/%s syscalls.S: %w", target.arch, err)
			}
		}
		if target.arch == "arm64" {
			syscallAssembly, err := os.ReadFile(filepath.Join(src, "syscalls.S"))
			if err != nil {
				return err
			}
			if err := verifyARM64PlatformRegister(string(syscallAssembly), false); err != nil {
				return fmt.Errorf("audit handwritten ARM64 assembly: %w", err)
			}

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
		var layout architectureLayout
		var blob []byte
		if target.coff {
			beginPath := filepath.Join(tmp, target.arch+"-begin.o")
			endPath := filepath.Join(tmp, target.arch+"-end.o")
			for _, assembly := range []struct{ source, output string }{{"unwind_begin.S", beginPath}, {"unwind_end.S", endPath}} {
				cmd = exec.Command(zig, "cc", "-target", target.triple, "-ffreestanding", "-c", "-o", assembly.output, filepath.Join(src, assembly.source))
				cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
				if err := cmd.Run(); err != nil {
					return fmt.Errorf("assemble Windows/%s %s: %w", target.arch, assembly.source, err)
				}
			}
			mapPath := filepath.Join(tmp, target.arch+".map")
			cmd = exec.Command(zig, "cc", "-target", target.triple, "-nostdlib", "-shared",
				"-Wl,--build-id=none", "-Wl,--no-undefined", "-Wl,--gc-sections", "-Wl,-e,churro_start",
				"-Wl,--image-base,0", "-Wl,/Brepro", "-o", target.arch+".elf", target.arch+"-begin.o", target.arch+".o", target.arch+"-syscalls.o", target.arch+"-end.o")
			cmd.Dir = tmp
			cmd.Env = append(os.Environ(), "LINK=/MAP:"+target.arch+".map")
			cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
			if err := cmd.Run(); err != nil {
				return fmt.Errorf("link Windows/%s: %w", target.arch, err)
			}
			blob, err = extractCOFFWithLayout(elfPath, mapPath, target.peMachine, &layout)
		} else {
			cmd = exec.Command(zig, "cc", "-target", target.triple, "-nostdlib", "-static", "-g",
				"-Wl,--build-id=none", "-Wl,--no-undefined", "-Wl,--gc-sections", "-Wl,-no-pie", "-Wl,-e,churro_start",
				"-Wl,-T,"+filepath.Join(src, "linker.ld"), "-o", elfPath, objectPath, syscallPath)
			cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
			if err := cmd.Run(); err != nil {
				return fmt.Errorf("link Windows/%s: %w", target.arch, err)
			}
			blob, err = extractWithLayout(elfPath, target.machine, &layout)
		}
		if err != nil {
			return fmt.Errorf("validate Windows/%s: %w", target.arch, err)
		}
		layouts.Architectures[target.arch] = layout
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
	data, err = json.MarshalIndent(layouts, "", "  ")
	if err != nil {
		return err
	}
	files["layout.json"] = append(data, '\n')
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
func verifyARM64PlatformRegister(assembly string, requirePEB ...bool) error {
	pebRequired := true
	if len(requirePEB) != 0 {
		pebRequired = requirePEB[0]
	}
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
	if reads == 0 && pebRequired {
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
				allowed = typ == uint32(elf.R_386_PC32) || typ == uint32(elf.R_386_PLT32) || typ == uint32(elf.R_386_GOTOFF) || typ == uint32(elf.R_386_GOTPC) || typ == uint32(elf.R_386_GOT32X)
			case elf.EM_X86_64:
				allowed = typ == uint32(elf.R_X86_64_PC32) || typ == uint32(elf.R_X86_64_PLT32) || typ == uint32(elf.R_X86_64_GOTPCRELX) || typ == uint32(elf.R_X86_64_REX_GOTPCRELX)
			case elf.EM_AARCH64:
				allowed = typ == uint32(elf.R_AARCH64_ADR_PREL_LO21) || typ == uint32(elf.R_AARCH64_CALL26) || typ == uint32(elf.R_AARCH64_JUMP26) || typ == uint32(elf.R_AARCH64_LD_PREL_LO19) || typ == uint32(elf.R_AARCH64_PREL32) || typ == uint32(elf.R_AARCH64_GOT_LD_PREL19) || typ == uint32(elf.R_AARCH64_ADR_GOT_PAGE) || typ == uint32(elf.R_AARCH64_LD64_GOT_LO12_NC)
			}
			if !allowed {
				return fmt.Errorf("non-PC-relative relocation type %d in %s", typ, section.Name)
			}
		}
	}
	return nil
}

func extract(path string, machine elf.Machine) ([]byte, error) {
	return extractWithLayout(path, machine, &architectureLayout{})
}

func extractWithLayout(path string, machine elf.Machine, layout *architectureLayout) ([]byte, error) {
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
	var start, config, payload, syscallDescriptors bool
	values := map[string]uint64{}
	for _, symbol := range symbols {
		if symbol.Section == elf.SHN_UNDEF && symbol.Name != "" {
			return nil, fmt.Errorf("undefined symbol %s", symbol.Name)
		}
		values[symbol.Name] = symbol.Value
		if symbol.Name == "churro_start" {
			start = symbol.Value == text.Addr
		}
		if symbol.Name == "config" {
			config = symbol.Value+symbol.Size == text.Addr+text.Size && symbol.Size == 480
		}
		if symbol.Name == "churro_payload" {
			payload = symbol.Value == text.Addr+text.Size
		}
		if symbol.Name == "churro_syscall_descs" {
			syscallDescriptors = symbol.Size == uint64(len(directServices)*directDescriptorSize)
		}
	}
	if !start || !config || !payload || !syscallDescriptors {
		return nil, fmt.Errorf("entry/config/payload/syscall-descriptor symbol layout is invalid")
	}

	data, err := text.Data()
	if err != nil {
		return nil, err
	}
	if len(data) < 480 {
		return nil, fmt.Errorf("empty loader")
	}
	configAddress := text.Addr + text.Size - 480
	if err := validateDirectSyscalls(data, values, text.Addr, configAddress, "386"); err != nil {
		return nil, err
	}
	previous := text.Addr
	for _, group := range encryptedGroups {
		name := strings.ToLower(group)
		startAddress, startOK := values["churro_"+name+"_start"]
		endAddress, endOK := values["churro_"+name+"_end"]
		if !startOK || !endOK || startAddress < previous || endAddress <= startAddress || endAddress > configAddress ||
			(startAddress-text.Addr)&4095 != 0 || (endAddress-text.Addr)&4095 != 0 {
			return nil, fmt.Errorf("%s encryption range is invalid", group)
		}
		layout.Sections = append(layout.Sections, sectionLayout{
			Name:  group,
			Start: uint32(startAddress - text.Addr),
			End:   uint32(endAddress - text.Addr),
		})
		previous = endAddress
	}
	if unload, ok := values["churro_unload"]; ok {
		if unload < text.Addr || unload >= configAddress || unload-text.Addr > uint64(^uint32(0)) {
			return nil, fmt.Errorf("churro_unload RVA is invalid")
		}
		rva := uint32(unload - text.Addr)
		layout.ChurroUnloadRVA = &rva
	}

	header := data[len(data)-480:]
	if !bytes.Equal(header[:8], []byte("CHURRO01")) || binary.LittleEndian.Uint32(header[8:12]) != 2 || !bytes.Equal(header[12:], make([]byte, 468)) {
		return nil, fmt.Errorf("trailing config is not the unpatched CHURRO01 descriptor")
	}
	return data, nil
}

type coffRange struct {
	start uint32
	end   uint32
	exec  bool
	read  bool
}

func verifyCOFFPIC(path string, machine uint16, requireFeature ...bool) error {
	featureRequired := true
	if len(requireFeature) != 0 {
		featureRequired = requireFeature[0]
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	f, err := pe.NewFile(bytes.NewReader(raw))
	if err != nil {
		return err
	}
	defer f.Close()
	if f.Machine != machine {
		return fmt.Errorf("unexpected COFF machine %#x", f.Machine)
	}
	features := 0
	featureIndex := ^uint32(0)
	for i := range f.COFFSymbols {
		symbol := &f.COFFSymbols[i]
		name, err := symbol.FullName(f.StringTable)
		if err != nil {
			return err
		}
		if name == "@feat.00" {
			features++
			featureIndex = uint32(i)
			if symbol.SectionNumber != -1 || symbol.Value != 0 {
				return fmt.Errorf("unsupported @feat.00 value %#x", symbol.Value)
			}
		}
	}
	if features > 1 || featureRequired && features != 1 {
		return fmt.Errorf("COFF object has %d @feat.00 symbols", features)
	}
	type pageBase struct {
		offset uint32
		used   bool
	}
	for _, section := range f.Sections {
		if section.Characteristics&0x200 != 0 || section.Characteristics&0x800 != 0 {
			continue
		}
		bases := map[uint32][]pageBase{}
		for index, relocation := range section.Relocs {
			if relocation.SymbolTableIndex >= uint32(len(f.COFFSymbols)) {
				return fmt.Errorf("invalid relocation symbol in %s", section.Name)
			}
			name, err := f.COFFSymbols[relocation.SymbolTableIndex].FullName(f.StringTable)
			if err != nil {
				return err
			}
			typ := relocation.Type
			allowed := false
			switch machine {
			case pe.IMAGE_FILE_MACHINE_AMD64:
				allowed = typ == 3 || typ >= 4 && typ <= 11
				if typ == 2 {
					allowed, err = validRefptr(section.Name, name)
				}
			case pe.IMAGE_FILE_MACHINE_ARM64:
				allowed = typ >= 2 && typ <= 13 && typ != 12 || typ == 13
				if typ == 14 {
					allowed, err = validRefptr(section.Name, name)
				}
			}
			if err != nil {
				return err
			}
			if !allowed {
				return fmt.Errorf("unexpected absolute/unsupported relocation type %d in %s", typ, section.Name)
			}
			if machine != pe.IMAGE_FILE_MACHINE_ARM64 {
				continue
			}
			at := uint64(section.Offset) + uint64(relocation.VirtualAddress)
			relocAt := uint64(section.PointerToRelocations) + uint64(index)*10
			if at+4 > uint64(len(raw)) || relocAt+10 > uint64(len(raw)) {
				return fmt.Errorf("relocation outside object in %s", section.Name)
			}
			instruction := binary.LittleEndian.Uint32(raw[at:])
			switch typ {
			case 4:
				if instruction&0x9f000000 != 0x90000000 {
					return fmt.Errorf("PAGEBASE_REL21 is not ADRP in %s at %#x", section.Name, relocation.VirtualAddress)
				}
				binary.LittleEndian.PutUint32(raw[at:], instruction&^uint32(1<<31))
				raw[relocAt+8] = 5
				bases[relocation.SymbolTableIndex] = append(bases[relocation.SymbolTableIndex], pageBase{offset: relocation.VirtualAddress})
			case 5:
				if instruction&0x9f000000 != 0x10000000 {
					return fmt.Errorf("REL21 is not ADR in %s at %#x", section.Name, relocation.VirtualAddress)
				}
			case 6, 7:
				var candidates []int
				for i, base := range bases[relocation.SymbolTableIndex] {
					if base.offset <= relocation.VirtualAddress && relocation.VirtualAddress-base.offset <= 4096 {
						candidates = append(candidates, i)
					}
				}
				if len(candidates) == 0 {
					return fmt.Errorf("page offset has no matching ADRP in %s at %#x", section.Name, relocation.VirtualAddress)
				}
				baseIndex := candidates[len(candidates)-1]
				for i := len(candidates) - 1; i >= 0; i-- {
					if !bases[relocation.SymbolTableIndex][candidates[i]].used {
						baseIndex = candidates[i]
						break
					}
				}
				bases[relocation.SymbolTableIndex][baseIndex].used = true
				if typ == 6 {
					if instruction&0x1f000000 != 0x11000000 || instruction&(1<<22) != 0 {
						return fmt.Errorf("PAGEOFFSET_12A is not unshifted ADD in %s at %#x", section.Name, relocation.VirtualAddress)
					}
				} else if instruction&0x3b000000 != 0x39000000 {
					return fmt.Errorf("PAGEOFFSET_12L is not unsigned LDR/STR in %s at %#x", section.Name, relocation.VirtualAddress)
				}
				binary.LittleEndian.PutUint32(raw[at:], instruction&^uint32(0xfff<<10))
				binary.LittleEndian.PutUint32(raw[relocAt+4:], featureIndex)
			}
		}
		for symbol, list := range bases {
			for _, base := range list {
				if !base.used {
					return fmt.Errorf("ADRP has no page-offset user for symbol %d in %s at %#x", symbol, section.Name, base.offset)
				}
			}
		}
	}
	if machine == pe.IMAGE_FILE_MACHINE_ARM64 {
		return os.WriteFile(path, raw, 0o644)
	}
	return nil
}

func validRefptr(section, symbol string) (bool, error) {
	if !strings.HasPrefix(section, ".rdata$.refptr.") || strings.TrimPrefix(section, ".rdata$.refptr.") != symbol {
		return false, nil
	}
	return true, nil
}

var mapSymbolPattern = regexp.MustCompile(`(?i)^\s*[0-9a-f]{4}:[0-9a-f]+\s+(\S+)\s+([0-9a-f]{16})\s+`)

func readCOFFMap(path string) (map[string]uint64, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	values := map[string]uint64{}
	for _, line := range strings.Split(string(data), "\n") {
		match := mapSymbolPattern.FindStringSubmatch(strings.TrimSuffix(line, "\r"))
		if match == nil {
			continue
		}
		value, err := strconv.ParseUint(match[2], 16, 64)
		if err != nil {
			return nil, err
		}
		values[match[1]] = value
	}
	return values, nil
}

func extractCOFFWithLayout(path, mapPath string, machine uint16, layout *architectureLayout) ([]byte, error) {
	f, err := pe.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if f.Machine != machine || f.TimeDateStamp == 0 {
		return nil, fmt.Errorf("COFF machine/timestamp is not reproducible: %#x/%#x", f.Machine, f.TimeDateStamp)
	}
	var entry uint32
	var imageBase uint64
	var directories [16]pe.DataDirectory
	switch header := f.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		entry, imageBase, directories = header.AddressOfEntryPoint, header.ImageBase, header.DataDirectory
	default:
		return nil, fmt.Errorf("64-bit COFF optional header required")
	}
	if imageBase != 0 {
		return nil, fmt.Errorf("image base is %#x, not zero", imageBase)
	}
	repro := false
	debug := directories[pe.IMAGE_DIRECTORY_ENTRY_DEBUG]
	for _, section := range f.Sections {
		if debug.Size == 0 || debug.VirtualAddress < section.VirtualAddress || uint64(debug.VirtualAddress)+uint64(debug.Size) > uint64(section.VirtualAddress)+uint64(section.Size) {
			continue
		}
		data, err := section.Data()
		if err != nil {
			return nil, err
		}
		offset := debug.VirtualAddress - section.VirtualAddress
		for pos := uint32(0); pos+28 <= debug.Size; pos += 28 {
			if binary.LittleEndian.Uint32(data[offset+pos+12:]) == 16 {
				repro = true
			}
		}
	}
	if !repro {
		return nil, fmt.Errorf("linked loader has no /Brepro debug record")
	}
	imports, err := f.ImportedLibraries()
	if err != nil {
		return nil, err
	}
	if len(imports) != 0 || directories[pe.IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress != 0 || directories[pe.IMAGE_DIRECTORY_ENTRY_IMPORT].Size != 0 {
		return nil, fmt.Errorf("linked loader has imports")
	}
	if directories[pe.IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress != 0 || directories[pe.IMAGE_DIRECTORY_ENTRY_BASERELOC].Size != 0 || (f.Section(".reloc") != nil && f.Section(".reloc").VirtualSize != 0) {
		return nil, fmt.Errorf("linked loader has a final .reloc section: directory=%#x/%#x", directories[pe.IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress, directories[pe.IMAGE_DIRECTORY_ENTRY_BASERELOC].Size)
	}
	text := f.Section(".text")
	if text == nil || text.VirtualSize == 0 || entry != text.VirtualAddress {
		return nil, fmt.Errorf("entry must begin .text")
	}
	first := text.VirtualAddress
	type outputSection struct {
		section *pe.Section
		start   uint32
		data    []byte
	}
	var outputs []outputSection
	var ranges []coffRange
	for _, section := range f.Sections {
		if section.VirtualSize == 0 || section.Characteristics&0x02000000 != 0 || section.Characteristics&0xe0000000 == 0 {
			continue
		}
		if section.VirtualAddress < first || section.VirtualAddress-first > ^uint32(0)-section.VirtualSize {
			return nil, fmt.Errorf("invalid allocated section %s", section.Name)
		}
		data, err := section.Data()
		if err != nil {
			return nil, err
		}
		if section.Name == ".buildid" {
			data = make([]byte, section.VirtualSize)
		}
		if uint64(len(data)) < uint64(section.VirtualSize) {
			data = append(data, make([]byte, int(section.VirtualSize)-len(data))...)
		}
		data = data[:section.VirtualSize]
		start := section.VirtualAddress - first
		for _, relocation := range section.Relocs {
			at := int(relocation.VirtualAddress)
			switch {
			case machine == pe.IMAGE_FILE_MACHINE_AMD64 && relocation.Type == 2 && at+4 <= len(data):
				value := binary.LittleEndian.Uint32(data[at:])
				if value >= first {
					binary.LittleEndian.PutUint32(data[at:], value-first)
				}
			case machine == pe.IMAGE_FILE_MACHINE_ARM64 && relocation.Type == 14 && at+8 <= len(data):
				value := binary.LittleEndian.Uint64(data[at:])
				if value >= uint64(first) {
					binary.LittleEndian.PutUint64(data[at:], value-uint64(first))
				}
			}
		}
		outputs = append(outputs, outputSection{section: section, start: start, data: data})
		ranges = append(ranges, coffRange{start: start, end: start + section.VirtualSize,
			exec: section.Characteristics&0x20000000 != 0, read: section.Characteristics&0x40000000 != 0})
	}
	sort.Slice(outputs, func(i, j int) bool { return outputs[i].start < outputs[j].start })
	var size uint32
	var previous uint32
	for i, output := range outputs {
		if i != 0 && output.start < previous {
			return nil, fmt.Errorf("overlapping allocated section %s", output.section.Name)
		}
		previous = output.start + output.section.VirtualSize
		if previous > size {
			size = previous
		}
	}
	if size < 480 {
		return nil, fmt.Errorf("empty loader")
	}
	blob := make([]byte, size)
	for _, output := range outputs {
		copy(blob[output.start:], output.data)
	}
	if machine == pe.IMAGE_FILE_MACHINE_ARM64 {
		if err := rejectARM64ADRP(blob, ranges); err != nil {
			return nil, err
		}
	}
	values, err := readCOFFMap(mapPath)
	if err != nil {
		return nil, err
	}
	normalizeSymbol := func(name string) (uint32, error) {
		value, ok := values[name]
		if !ok || value < uint64(first) || value-uint64(first) > uint64(^uint32(0)) {
			return 0, fmt.Errorf("missing or invalid %s symbol", name)
		}
		return uint32(value - uint64(first)), nil
	}
	start, err := normalizeSymbol("churro_start")
	if err != nil || start != 0 {
		return nil, fmt.Errorf("churro_start is not RVA zero")
	}
	config, err := normalizeSymbol("config")
	if err != nil {
		return nil, err
	}
	payload, err := normalizeSymbol("churro_payload")
	if err != nil || payload != config+480 || uint64(payload) != uint64(len(blob)) {
		return nil, fmt.Errorf("descriptor is not last: config=%#x payload=%#x size=%#x", config, payload, len(blob))
	}
	directArchitecture := "amd64"
	if machine == pe.IMAGE_FILE_MACHINE_ARM64 {
		directArchitecture = "arm64"
	}
	if err := validateDirectSyscalls(blob, values, uint64(first), uint64(config), directArchitecture); err != nil {
		return nil, err
	}
	if err := validateEncryptedLayout(values, uint64(first), config, layout); err != nil {
		return nil, err
	}
	if unload, ok := values["churro_unload"]; ok {
		if unload < uint64(first) || unload >= uint64(first)+uint64(config) || unload-uint64(first) > uint64(^uint32(0)) {
			return nil, fmt.Errorf("churro_unload RVA is invalid")
		}
		rva := uint32(unload - uint64(first))
		layout.ChurroUnloadRVA = &rva
	}
	if !bytes.Equal(blob[config:config+8], []byte("CHURRO01")) || binary.LittleEndian.Uint32(blob[config+8:config+12]) != 2 || !bytes.Equal(blob[config+12:payload], make([]byte, 468)) {
		return nil, fmt.Errorf("trailing config is not the unpatched CHURRO01 descriptor")
	}
	exception := directories[pe.IMAGE_DIRECTORY_ENTRY_EXCEPTION]
	if exception.VirtualAddress < first || exception.Size == 0 {
		return nil, fmt.Errorf("exception directory is missing")
	}
	exceptionRVA := exception.VirtualAddress - first
	if uint64(exceptionRVA)+uint64(exception.Size) > uint64(len(blob)) {
		return nil, fmt.Errorf("exception directory is outside blob")
	}
	pdataStart, err := normalizeSymbol("churro_pdata_start")
	if err != nil {
		return nil, err
	}
	pdataEnd, err := normalizeSymbol("churro_pdata_end")
	if err != nil || pdataStart != exceptionRVA || uint64(pdataEnd) != uint64(exceptionRVA)+uint64(exception.Size) {
		return nil, fmt.Errorf("pdata boundaries differ from exception directory")
	}
	if err := normalizeExceptionTable(blob, exceptionRVA, exception.Size, machine, first, ranges); err != nil {
		return nil, err
	}
	return blob, nil
}

// Validate the final linked instructions as well as their symbols. Object PIC
// audits catch absolute addresses; these checks tie every entry to its own
// descriptor and prove all resident state survives every encrypted group.
func validateDirectSyscalls(blob []byte, values map[string]uint64, first, config uint64, architecture string) error {
	var stubSize uint64
	switch architecture {
	case "386":
		stubSize = 48
	case "amd64":
		stubSize = 12
	case "arm64":
		stubSize = 8
	default:
		return fmt.Errorf("unsupported direct-syscall architecture %q", architecture)
	}
	if config > uint64(len(blob)) {
		return fmt.Errorf("configuration RVA %#x is outside loader size %#x", config, len(blob))
	}
	type interval struct {
		start uint64
		end   uint64
		name  string
	}
	var encrypted []interval
	for _, group := range encryptedGroups {
		name := strings.ToLower(group)
		start, startOK := values["churro_"+name+"_start"]
		end, endOK := values["churro_"+name+"_end"]
		if startOK && endOK && start >= first && end >= start {
			encrypted = append(encrypted, interval{start: start - first, end: end - first, name: group})
		}
	}
	var resident []interval
	checkRange := func(name string, address, size uint64) (uint64, error) {
		if address < first {
			return 0, fmt.Errorf("%s precedes loader image", name)
		}
		rva := address - first
		if rva > config || size > config-rva || rva > uint64(len(blob)) || size > uint64(len(blob))-rva {
			return 0, fmt.Errorf("%s range %#x-%#x is not before config %#x", name, rva, rva+size, config)
		}
		for _, group := range encrypted {
			if rva < group.end && group.start < rva+size {
				return 0, fmt.Errorf("%s overlaps encrypted group %s", name, group.name)
			}
		}
		resident = append(resident, interval{start: rva, end: rva + size, name: name})
		return rva, nil
	}

	descriptorAddress, ok := values["churro_syscall_descs"]
	if !ok {
		return fmt.Errorf("missing churro_syscall_descs symbol")
	}
	descriptorTableSize := uint64(len(directServices) * directDescriptorSize)
	descriptorRVA, err := checkRange("churro_syscall_descs", descriptorAddress, descriptorTableSize)
	if err != nil {
		return err
	}
	if descriptorRVA&3 != 0 {
		return fmt.Errorf("churro_syscall_descs is not u32-aligned")
	}
	for i := range directServices {
		at := descriptorRVA + uint64(i*directDescriptorSize)
		if at+directDescriptorSize > descriptorRVA+descriptorTableSize {
			return fmt.Errorf("syscall descriptor %d is truncated", i)
		}
	}

	for i, service := range directServices {
		address, ok := values[service.name]
		if !ok {
			return fmt.Errorf("missing %s symbol", service.name)
		}
		rva, err := checkRange(service.name, address, stubSize)
		if err != nil {
			return err
		}
		code := blob[rva : rva+stubSize]
		expectedDescriptor := int64(descriptorRVA) + int64(i*directDescriptorSize)
		switch architecture {
		case "amd64":
			movR10 := bytes.Equal(code[:3], []byte{0x49, 0x89, 0xca}) || bytes.Equal(code[:3], []byte{0x4c, 0x8b, 0xd1})
			if !movR10 || !bytes.Equal(code[3:5], []byte{0x8b, 0x05}) || !bytes.Equal(code[9:], []byte{0x0f, 0x05, 0xc3}) {
				return fmt.Errorf("%s is not the AMD64 RIP-relative leaf stub: % x", service.name, code)
			}
			actualDescriptor := int64(rva+9) + int64(int32(binary.LittleEndian.Uint32(code[5:9])))
			if actualDescriptor != expectedDescriptor {
				return fmt.Errorf("%s loads descriptor %#x, want %#x", service.name, actualDescriptor, expectedDescriptor)
			}
		case "386":
			expected := []byte{
				0xe8, 0, 0, 0, 0, 0x58, 0x8b, 0x80, 0, 0, 0, 0,
				0x64, 0x8b, 0x0d, 0xc0, 0, 0, 0, 0x85, 0xc9, 0x74, 0x10,
				0x31, 0xc9, 0x8d, 0x54, 0x24, 0x04, 0x64, 0xff, 0x15, 0xc0, 0, 0, 0,
				0xc2, 0, 0, 0x8d, 0x54, 0x24, 0x04, 0xcd, 0x2e, 0xc2, 0, 0,
			}
			copy(expected[8:12], code[8:12])
			binary.LittleEndian.PutUint16(expected[37:39], service.argBytes)
			binary.LittleEndian.PutUint16(expected[46:48], service.argBytes)
			if !bytes.Equal(code, expected) {
				return fmt.Errorf("%s is not the 386 WOW64/native stub with ret %d", service.name, service.argBytes)
			}
			actualDescriptor := int64(rva+5) + int64(int32(binary.LittleEndian.Uint32(code[8:12])))
			if actualDescriptor != expectedDescriptor {
				return fmt.Errorf("%s loads full EAX descriptor %#x, want %#x", service.name, actualDescriptor, expectedDescriptor)
			}
		case "arm64":
			if rva&3 != 0 || binary.LittleEndian.Uint32(code) != 0xd4000001 || binary.LittleEndian.Uint32(code[4:]) != 0xd65f03c0 {
				return fmt.Errorf("%s is not an aligned svc #0; ret ARM64 stub", service.name)
			}
		}
	}
	sort.Slice(resident, func(i, j int) bool { return resident[i].start < resident[j].start })
	for i := 1; i < len(resident); i++ {
		if resident[i].start < resident[i-1].end {
			return fmt.Errorf("resident direct-syscall ranges %s and %s overlap", resident[i-1].name, resident[i].name)
		}
	}
	return nil
}

func validateEncryptedLayout(values map[string]uint64, first uint64, config uint32, layout *architectureLayout) error {
	var ranges []coffRange
	for _, group := range encryptedGroups {
		name := strings.ToLower(group)
		start, startOK := values["churro_"+name+"_start"]
		end, endOK := values["churro_"+name+"_end"]
		if !startOK || !endOK || start < first || end <= start || end-start > uint64(^uint32(0)) || start-first > uint64(^uint32(0)) ||
			(start-first)&4095 != 0 || (end-first)&4095 != 0 || end-first > uint64(config) {
			return fmt.Errorf("%s encryption range is invalid", group)
		}
		startRVA, endRVA := uint32(start-first), uint32(end-first)
		layout.Sections = append(layout.Sections, sectionLayout{Name: group, Start: startRVA, End: endRVA})
		ranges = append(ranges, coffRange{start: startRVA, end: endRVA})
	}
	for i, a := range ranges {
		for j := i + 1; j < len(ranges); j++ {
			b := ranges[j]
			if a.start < b.end && b.start < a.end {
				return fmt.Errorf("encrypted ranges overlap")
			}
		}
	}
	return nil
}

func rejectARM64ADRP(blob []byte, ranges []coffRange) error {
	for _, r := range ranges {
		if !r.exec {
			continue
		}
		for at := r.start; at+4 <= r.end; at += 4 {
			if binary.LittleEndian.Uint32(blob[at:])&0x9f000000 == 0x90000000 {
				return fmt.Errorf("page-dependent ARM64 ADRP remains at blob offset %#x", at)
			}
		}
	}
	return nil
}

func normalizeExceptionTable(blob []byte, rva, size uint32, machine uint16, first uint32, ranges []coffRange) error {
	recordSize := uint32(12)
	if machine == pe.IMAGE_FILE_MACHINE_ARM64 {
		recordSize = 8
	}
	if size%recordSize != 0 {
		return fmt.Errorf("partial runtime-function record")
	}
	inBlob := func(offset, length uint32, executable bool) bool {
		if uint64(offset)+uint64(length) > uint64(len(blob)) {
			return false
		}
		for _, r := range ranges {
			if offset >= r.start && offset+length <= r.end && (executable && r.exec || !executable && r.read) {
				return true
			}
		}
		return false
	}
	normalize := func(raw uint32) (uint32, error) {
		if raw < first {
			return 0, fmt.Errorf("RVA %#x precedes first text RVA %#x", raw, first)
		}
		return raw - first, nil
	}
	var previous uint32
	normalizedAMD64 := map[uint32]bool{}
	normalizedARM64 := map[uint32]bool{}
	for pos := uint32(0); pos < size; pos += recordSize {
		at := rva + pos
		begin, err := normalize(binary.LittleEndian.Uint32(blob[at:]))
		if err != nil || pos != 0 && begin <= previous || !inBlob(begin, 1, true) {
			return fmt.Errorf("unsorted/out-of-range runtime-function record at %#x", at)
		}
		previous = begin
		binary.LittleEndian.PutUint32(blob[at:], begin)
		if machine == pe.IMAGE_FILE_MACHINE_ARM64 {
			unwind := binary.LittleEndian.Uint32(blob[at+4:])
			if unwind&3 == 0 {
				unwind, err = normalize(unwind)
				if err != nil || !inBlob(unwind, 4, false) {
					return fmt.Errorf("ARM64 unwind data outside blob at %#x", at)
				}
				if !normalizedARM64[unwind] {
					if err := normalizeARM64Unwind(blob, unwind, first, inBlob); err != nil {
						return fmt.Errorf("invalid ARM64 unwind data at %#x: %w", at, err)
					}
					normalizedARM64[unwind] = true
				}
				binary.LittleEndian.PutUint32(blob[at+4:], unwind)
			} else if unwind&3 == 3 {
				return fmt.Errorf("reserved ARM64 packed unwind encoding at %#x", at)
			}
			continue
		}
		end, err := normalize(binary.LittleEndian.Uint32(blob[at+4:]))
		if err != nil || end <= begin || !inBlob(begin, end-begin, true) {
			return fmt.Errorf("amd64 function range outside executable data at %#x", at)
		}
		unwind, err := normalize(binary.LittleEndian.Uint32(blob[at+8:]))
		if err != nil {
			return err
		}
		if err := normalizeAMD64UnwindSeen(blob, unwind, first, inBlob, 0, normalizedAMD64); err != nil {
			return fmt.Errorf("invalid amd64 unwind data at %#x (ranges %#v): %w", at, ranges, err)
		}
		binary.LittleEndian.PutUint32(blob[at+4:], end)
		binary.LittleEndian.PutUint32(blob[at+8:], unwind)
	}
	return nil
}

func normalizeARM64Unwind(blob []byte, rva, first uint32, inBlob func(uint32, uint32, bool) bool) error {
	header := binary.LittleEndian.Uint32(blob[rva:])
	codeWords := (header >> 27) & 31
	epilogues := (header >> 22) & 31
	words := uint32(1)
	if epilogues == 0 && codeWords == 0 {
		if !inBlob(rva, 8, false) {
			return fmt.Errorf("extended unwind header outside readable data")
		}
		extension := binary.LittleEndian.Uint32(blob[rva+4:])
		codeWords = (extension >> 16) & 0xff
		epilogues = extension & 0xffff
		words++
	}
	if header&(1<<21) == 0 {
		words += epilogues
	}
	words += codeWords
	if !inBlob(rva, words*4, false) {
		return fmt.Errorf("unwind codes outside readable data")
	}
	if header&(1<<20) == 0 {
		return nil
	}
	handler := rva + words*4
	if !inBlob(handler, 4, false) {
		return fmt.Errorf("exception handler outside readable data")
	}
	raw := binary.LittleEndian.Uint32(blob[handler:])
	if raw < first || !inBlob(raw-first, 1, true) {
		return fmt.Errorf("exception handler outside executable data")
	}
	binary.LittleEndian.PutUint32(blob[handler:], raw-first)
	return nil
}

func normalizeAMD64Unwind(blob []byte, rva, first uint32, inBlob func(uint32, uint32, bool) bool, depth int) error {
	return normalizeAMD64UnwindSeen(blob, rva, first, inBlob, depth, map[uint32]bool{})
}

func normalizeAMD64UnwindSeen(blob []byte, rva, first uint32, inBlob func(uint32, uint32, bool) bool, depth int, seen map[uint32]bool) error {
	if seen[rva] {
		return nil
	}
	seen[rva] = true
	if depth > 16 || !inBlob(rva, 4, false) {
		return fmt.Errorf("unwind header outside readable data")
	}
	header := binary.LittleEndian.Uint32(blob[rva:])
	version := header & 7
	flags := (header >> 3) & 0x1f
	codes := (header >> 16) & 0xff
	if version != 1 && version != 2 || flags&^7 != 0 {
		return fmt.Errorf("unsupported UNWIND_INFO header %#x", header)
	}
	length := uint32(4 + ((codes+1)&^1)*2)
	if !inBlob(rva, length, false) {
		return fmt.Errorf("unwind codes outside readable data: rva=%#x length=%#x header=%#x", rva, length, header)
	}
	if flags&3 != 0 && flags&4 != 0 {
		return fmt.Errorf("handler and chained info share one slot")
	}
	if flags&3 != 0 {
		if !inBlob(rva, length+4, false) {
			return fmt.Errorf("handler outside readable data")
		}
		at := rva + length
		raw := binary.LittleEndian.Uint32(blob[at:])
		if raw < first || !inBlob(raw-first, 1, true) {
			return fmt.Errorf("handler outside executable data")
		}
		binary.LittleEndian.PutUint32(blob[at:], raw-first)
		if inBlob(at+4, 4, false) {
			count := binary.LittleEndian.Uint32(blob[at+4:])
			if uint64(count) > (uint64(len(blob))-uint64(at+8))/16 || !inBlob(at+8, count*16, false) {
				return fmt.Errorf("scope table outside readable data")
			}
			for i := uint32(0); i < count; i++ {
				record := at + 8 + i*16
				for field := uint32(0); field < 4; field++ {
					offset := record + field*4
					value := binary.LittleEndian.Uint32(blob[offset:])
					if value == 0 {
						continue
					}
					if value < first || !inBlob(value-first, 1, field != 2) {
						return fmt.Errorf("invalid scope table entry at %#x", offset)
					}
					binary.LittleEndian.PutUint32(blob[offset:], value-first)
				}
			}
		}
	}
	if flags&4 != 0 {
		if !inBlob(rva, length+12, false) {
			return fmt.Errorf("chained record outside readable data")
		}
		at := rva + length
		begin := binary.LittleEndian.Uint32(blob[at:])
		end := binary.LittleEndian.Uint32(blob[at+4:])
		unwind := binary.LittleEndian.Uint32(blob[at+8:])
		if begin < first || end < first || unwind < first || end <= begin || !inBlob(begin-first, end-begin, true) {
			return fmt.Errorf("invalid chained runtime function")
		}
		if err := normalizeAMD64UnwindSeen(blob, unwind-first, first, inBlob, depth+1, seen); err != nil {
			return err
		}
		binary.LittleEndian.PutUint32(blob[at:], begin-first)
		binary.LittleEndian.PutUint32(blob[at+4:], end-first)
		binary.LittleEndian.PutUint32(blob[at+8:], unwind-first)
	}
	return nil
}

func digest(data []byte) string {
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}
