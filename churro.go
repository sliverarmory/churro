// Package churro converts native Windows DLLs into position-independent code.
// The generated code must execute in a Windows process of the DLL's architecture.
package churro

import (
	"bytes"
	cryptorand "crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	mathrand "math/rand"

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
	// Randomize encrypts the payload and loader and varies the decoder and API hashes.
	Randomize bool
	// Seed makes randomized output reproducible when nonzero.
	Seed uint64
	// HeaderOverwrite erases PE headers, or substitutes decoy headers in decoy mode.
	HeaderOverwrite bool
	// DecoyPath backs the mapped image with a native PE file at runtime.
	DecoyPath string
	// NativePath loads the actual DLL through Windows' native loader at runtime.
	NativePath string
	// SectionEncrypt encrypts code sections between loader phases and requires initial RWX.
	SectionEncrypt bool
	// ScrubMetadata erases processed relocation and import lookup data.
	ScrubMetadata bool
	// UnloadSupport retains context for a later explicit unload call.
	UnloadSupport bool
	// KeepImage leaves the manually mapped image or native module resident after unload.
	KeepImage bool
	// DirectSyscalls uses direct NT system calls and requires initial RWX.
	DirectSyscalls bool
}

// DLLToShellcode validates a native DLL, selects its embedded loader, and returns
// a new buffer. Neither the input nor the shared embedded loader is modified.
// The buffer's entry is uint32_t(void), using the Windows C ABI. Zero means the
// DLL initialized and the export returned. Unless explicitly unloaded, the
// mapped DLL remains resident for the life of the process, including runtime
// threads it started.
func DLLToShellcode(dll []byte, options Options) ([]byte, error) {
	entry := options.Entry
	if entry == "" {
		entry = "StartW"
	}
	if len(entry) > 255 || bytes.IndexByte([]byte(entry), 0) >= 0 {
		return nil, fmt.Errorf("entry must be a non-NUL export name of at most 255 bytes")
	}
	if len(options.DecoyPath) > 259 || len(options.NativePath) > 259 ||
		bytes.IndexByte([]byte(options.DecoyPath), 0) >= 0 || bytes.IndexByte([]byte(options.NativePath), 0) >= 0 {
		return nil, fmt.Errorf("runtime paths must be non-NUL strings of at most 259 bytes")
	}
	if options.DecoyPath != "" && options.NativePath != "" {
		return nil, fmt.Errorf("decoy and native loader paths are mutually exclusive")
	}
	if options.KeepImage && !options.UnloadSupport {
		return nil, fmt.Errorf("keep image requires unload support")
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
	const configSize = stage0.ConfigSize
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
	binary.LittleEndian.PutUint32(header[8:], 2)
	var flags uint32
	if options.Compress {
		flags = 1
	}
	if options.HeaderOverwrite {
		flags |= 4
	}
	if options.DecoyPath != "" {
		flags |= 8
	}
	if options.NativePath != "" {
		flags |= 16
	}
	if options.SectionEncrypt {
		flags |= 32
	}
	if options.UnloadSupport {
		flags |= 64
	}
	if options.ScrubMetadata {
		flags |= 128
	}
	if options.KeepImage {
		flags |= 256
	}
	if options.DirectSyscalls {
		flags |= 0x200
	}
	if options.Randomize {
		flags |= 2
	} else if options.Seed != 0 {
		return nil, fmt.Errorf("seed requires randomization")
	}
	binary.LittleEndian.PutUint32(header[12:], flags)
	binary.LittleEndian.PutUint32(header[16:], uint32(len(payload)))
	binary.LittleEndian.PutUint32(header[20:], uint32(len(dll)))
	binary.LittleEndian.PutUint32(header[24:], rva)
	binary.LittleEndian.PutUint64(header[72:], uint64(len(loader)))
	var unloadRVA uint32
	if options.UnloadSupport {
		unloadRVA, err = stage0.UnloadRVA(p.arch)
		if err != nil {
			return nil, err
		}
	}
	binary.LittleEndian.PutUint32(header[28:], unloadRVA)
	path := options.DecoyPath
	if path == "" {
		path = options.NativePath
	}
	copy(header[216:480], path)
	if err := stage0.PatchHashes(header, 0); err != nil {
		return nil, err
	}
	copy(out[len(loader):], payload)
	var entropy io.Reader = cryptorand.Reader
	if options.Randomize && options.Seed != 0 {
		entropy = mathrand.New(mathrand.NewSource(int64(options.Seed)))
	}
	if options.SectionEncrypt {
		keys := [4]byte{0x11, 0x23, 0x45, 0x67}
		if options.Randomize {
			if _, err := io.ReadFull(entropy, keys[:]); err != nil {
				return nil, err
			}
		}
		if err := stage0.EncryptSections(p.arch, out[:len(loader)], keys); err != nil {
			return nil, err
		}
	}
	if options.Randomize {
		return stage0.Randomize(p.arch, out[:len(loader)], out[len(loader):], entropy)
	}
	return out, nil
}
