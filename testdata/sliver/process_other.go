//go:build !windows

package main

import (
	"errors"
	"os/exec"
)

// Keep pure protocol/report unit tests runnable on the build host. Execution
// itself is Windows-only and cannot silently become cross-build coverage.
type processTree struct{}

func newProcessTree() (processTree, error) {
	return processTree{}, errors.New("Sliver E2E execution requires Windows")
}
func (*processTree) attach(*exec.Cmd) error { return errors.New("requires Windows") }
func (*processTree) kill() error            { return nil }
func (*processTree) close() error           { return nil }
func nativeHost() (hostEvidence, error) {
	return hostEvidence{}, errors.New("Sliver E2E execution requires Windows")
}
