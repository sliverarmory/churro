// Package stage0 contains the checked-in Windows loader images.
package stage0

import (
	_ "embed"
	"fmt"
)

const ConfigSize = 480

//go:embed stage0_windows_386.bin
var loader386 []byte

//go:embed stage0_windows_amd64.bin
var loaderAMD64 []byte

//go:embed stage0_windows_arm64.bin
var loaderARM64 []byte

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
