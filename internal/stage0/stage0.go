// Package stage0 contains the checked-in Windows loader images.
package stage0

import (
	_ "embed"
	"encoding/json"
	"fmt"
)

const ConfigSize = 480

//go:embed stage0_windows_386.bin
var loader386 []byte

//go:embed stage0_windows_amd64.bin
var loaderAMD64 []byte

//go:embed stage0_windows_arm64.bin
var loaderARM64 []byte

//go:embed layout.json
var encodedLayouts []byte

type layoutFile struct {
	Version       int                           `json:"version"`
	Architectures map[string]architectureLayout `json:"architectures"`
}

type architectureLayout struct {
	Sections        []sectionLayout `json:"sections"`
	ChurroUnloadRVA *uint32         `json:"churro_unload_rva"`
}

type sectionLayout struct {
	Name  string `json:"name"`
	Start uint32 `json:"start"`
	End   uint32 `json:"end"`
}

var layouts = func() layoutFile {
	var parsed layoutFile
	if err := json.Unmarshal(encodedLayouts, &parsed); err != nil {
		panic("stage0: invalid embedded layout.json: " + err.Error())
	}
	if parsed.Version != 1 {
		panic(fmt.Sprintf("stage0: unsupported layout version %d", parsed.Version))
	}
	return parsed
}()

// Blob returns a private copy: callers may patch its trailing configuration.
func Blob(arch string) ([]byte, error) {
	var data []byte
	switch arch {
	case "386":
		data = loader386
	case "amd64":
		data = loaderAMD64
	case "arm64":
		data = loaderARM64
	default:
		return nil, fmt.Errorf("stage0: unsupported Windows architecture %q", arch)
	}
	return append([]byte(nil), data...), nil
}

// EncryptSections XORs each nonzero-key group in a plaintext loader and stores
// the four keys in reserved3. Calling it twice toggles the encryption twice.
// The caller remains responsible for setting descriptor flag bit 5.
func EncryptSections(arch string, loader []byte, keys [4]byte) error {
	layout, ok := layouts.Architectures[arch]
	if !ok {
		return fmt.Errorf("stage0: unsupported Windows architecture %q", arch)
	}
	if len(loader) < ConfigSize {
		return fmt.Errorf("stage0: %s loader is %d bytes, need at least %d", arch, len(loader), ConfigSize)
	}
	if len(layout.Sections) != 4 {
		return fmt.Errorf("stage0: %s layout has %d encrypted sections", arch, len(layout.Sections))
	}
	codeEnd := uint32(len(loader) - ConfigSize)
	for i, section := range layout.Sections {
		expected := [...]string{"HASH", "CIPHER", "DEPACK", "MAIN"}[i]
		if section.Name != expected || section.Start >= section.End || section.End > codeEnd || section.Start&4095 != 0 || section.End&4095 != 0 {
			return fmt.Errorf("stage0: invalid %s range in %s layout", expected, arch)
		}
		for j := 0; j < i; j++ {
			other := layout.Sections[j]
			if section.Start < other.End && other.Start < section.End {
				return fmt.Errorf("stage0: overlapping encrypted ranges in %s layout", arch)
			}
		}
		if keys[i] == 0 {
			continue
		}
		for at := section.Start; at < section.End; at++ {
			loader[at] ^= keys[i]
		}
	}
	copy(loader[len(loader)-4:], keys[:])
	return nil
}

// UnloadRVA returns churro_unload's offset from the beginning of the loader.
func UnloadRVA(arch string) (uint32, error) {
	layout, ok := layouts.Architectures[arch]
	if !ok {
		return 0, fmt.Errorf("stage0: unsupported Windows architecture %q", arch)
	}
	if layout.ChurroUnloadRVA == nil {
		return 0, fmt.Errorf("stage0: %s loader has no churro_unload symbol", arch)
	}
	rva := *layout.ChurroUnloadRVA
	blob, err := Blob(arch)
	if err != nil {
		return 0, err
	}
	if rva >= uint32(len(blob)-ConfigSize) {
		return 0, fmt.Errorf("stage0: %s churro_unload RVA is outside the loader", arch)
	}
	for _, section := range layout.Sections {
		if rva >= section.Start && rva < section.End {
			return 0, fmt.Errorf("stage0: %s churro_unload is not resident", arch)
		}
	}
	return rva, nil
}
