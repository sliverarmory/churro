// Package churro converts native Windows DLLs into position-independent code.
// The generated code must execute in a Windows process of the DLL's architecture.
package churro

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/sliverarmory/churro/internal/aplib"
	"github.com/sliverarmory/churro/internal/stage0"
)

//go:generate go run ./internal/stage0/genstage0

// Options controls DLL conversion. The zero value calls StartW without compression.
type Options struct {
	// Entry is an exported void(void) C function (cdecl on 386).
	Entry string
	// Compress embeds an AP32 aPLib stream instead of the original DLL bytes.
	Compress bool
}

// DLLToShellcode validates a native DLL, selects its embedded loader, and returns
// a new buffer. Neither the input nor the shared embedded loader is modified.
// The buffer's entry is uint32_t(void), using the Windows C ABI. Zero means the
// DLL initialized and the export returned. The mapped DLL remains resident for
// the life of the process, including any runtime threads it started.
func DLLToShellcode(dll []byte, options Options) ([]byte, error) {
	entry := options.Entry
	if entry == "" {
		entry = "StartW"
	}
	if len(entry) > 255 || bytes.IndexByte([]byte(entry), 0) >= 0 {
		return nil, fmt.Errorf("entry must be a non-NUL export name of at most 255 bytes")
	}
	p, err := parseDLL(dll)
	if err != nil {
		return nil, err
	}
	rva, err := p.export(entry)
	if err != nil {
		return nil, err
	}
	loader, err := stage0.Blob(p.arch)
	if err != nil {
		return nil, err
	}
	const configSize = 32
	if len(loader) < configSize || string(loader[len(loader)-configSize:len(loader)-configSize+8]) != "CHURRO01" {
		return nil, fmt.Errorf("invalid embedded %s loader; run go generate ./...", p.arch)
	}
	payload := dll
	if options.Compress {
		payload, err = aplib.PackSafe(dll)
		if err != nil {
			return nil, fmt.Errorf("compress DLL: %w", err)
		}
	}
	out := make([]byte, len(loader)+len(payload))
	copy(out, loader)
	header := out[len(loader)-configSize : len(loader)]
	binary.LittleEndian.PutUint32(header[8:], 1)
	var flags uint32
	if options.Compress {
		flags = 1
	}
	binary.LittleEndian.PutUint32(header[12:], flags)
	binary.LittleEndian.PutUint32(header[16:], uint32(len(payload)))
	binary.LittleEndian.PutUint32(header[20:], uint32(len(dll)))
	binary.LittleEndian.PutUint32(header[24:], rva)
	binary.LittleEndian.PutUint32(header[28:], 0)
	copy(out[len(loader):], payload)
	return out, nil
}
