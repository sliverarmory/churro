package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/sliverarmory/churro"
	"github.com/spf13/cobra"
)

var version = "dev"

func command() *cobra.Command {
	var output string
	var options churro.Options
	var disableRandomize, disableHeaderOverwrite, disableSectionEncrypt bool
	var disableScrubMetadata, disableUnloadSupport, disableKeepImage, disableDirectSyscalls bool
	c := &cobra.Command{
		Use:           "churro [flags] library.dll",
		Short:         "Convert a native Windows DLL into position-independent code",
		Version:       version,
		Args:          cobra.ExactArgs(1),
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(c *cobra.Command, args []string) error {
			options.Randomize = !disableRandomize
			options.HeaderOverwrite = !disableHeaderOverwrite
			options.SectionEncrypt = !disableSectionEncrypt
			options.ScrubMetadata = !disableScrubMetadata
			options.UnloadSupport = !disableUnloadSupport
			options.KeepImage = !disableKeepImage
			options.DirectSyscalls = !disableDirectSyscalls
			input := args[0]
			if output == "" {
				output = input + ".bin"
			}
			inPath, err := filepath.Abs(input)
			if err != nil {
				return err
			}
			outPath, err := filepath.Abs(output)
			if err != nil {
				return err
			}
			if inPath == outPath {
				return fmt.Errorf("output must not overwrite the input DLL")
			}
			in, err := os.Open(input)
			if err != nil {
				return err
			}
			defer in.Close()
			info, err := in.Stat()
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("input must be a regular DLL file")
			}
			if outInfo, err := os.Stat(output); err == nil && os.SameFile(info, outInfo) {
				return fmt.Errorf("output must not overwrite the input DLL")
			}
			const max = 256 << 20
			if info.Size() > max {
				return fmt.Errorf("input DLL exceeds 256 MiB")
			}
			dll, err := io.ReadAll(io.LimitReader(in, max+1))
			if err != nil {
				return err
			}
			blob, err := churro.DLLToShellcode(dll, options)
			if err != nil {
				return err
			}
			// Conversion must succeed before touching the destination. Rename a
			// complete temporary file so failures cannot leave a partial blob.
			tmp, err := os.CreateTemp(filepath.Dir(outPath), ".churro-*.bin")
			if err != nil {
				return err
			}
			defer os.Remove(tmp.Name())
			if _, err := tmp.Write(blob); err != nil {
				tmp.Close()
				return err
			}
			if err := tmp.Close(); err != nil {
				return err
			}
			if err := os.Rename(tmp.Name(), outPath); err != nil {
				return err
			}
			_, err = fmt.Fprintf(c.OutOrStdout(), "Wrote %d bytes to %s\n", len(blob), output)
			return err
		},
	}
	c.Flags().StringVarP(&output, "out", "o", "", "Output file (default: input.dll.bin)")
	c.Flags().StringVar(&options.Entry, "entry", "StartW", "Exported void(void) C function")
	c.Flags().StringVar(&options.Entry, "call-export", "StartW", "Alias for --entry")
	c.Flags().BoolVar(&options.Compress, "compress", false, "Compress the DLL with aPLib (AP32)")
	c.Flags().BoolVar(&options.Compress, "compression", false, "Alias for --compress")
	c.Flags().BoolVar(&disableRandomize, "disable-randomize", false, "Disable loader and payload encryption and randomization")
	c.Flags().Uint64Var(&options.Seed, "seed", 0, "Reproducible randomization seed (requires randomization)")
	c.Flags().BoolVar(&disableHeaderOverwrite, "disable-header-overwrite", false, "Preserve PE headers instead of erasing or substituting them")
	c.Flags().StringVar(&options.DecoyPath, "decoy-path", "", "Back the mapped image with this native PE file")
	c.Flags().StringVar(&options.NativePath, "native-path", "", "Load the actual DLL through Windows' native loader")
	c.Flags().BoolVar(&disableSectionEncrypt, "disable-section-encrypt", false, "Disable code section encryption between loader phases")
	c.Flags().BoolVar(&disableScrubMetadata, "disable-scrub-metadata", false, "Retain processed relocation and import lookup data")
	c.Flags().BoolVar(&disableUnloadSupport, "disable-unload-support", false, "Do not retain context for an explicit unload call")
	c.Flags().BoolVar(&disableKeepImage, "disable-keep-image", false, "Release the mapped image after unload")
	c.Flags().BoolVar(&disableDirectSyscalls, "disable-direct-syscalls", false, "Use ntdll/kernel32 APIs instead of direct NT system calls")
	return c
}

func main() {
	if err := command().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "churro:", err)
		os.Exit(1)
	}
}
