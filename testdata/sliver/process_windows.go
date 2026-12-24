//go:build windows

package main

import (
	"encoding/binary"
	"fmt"
	"os/exec"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

type processTree struct{ job windows.Handle }

func newProcessTree() (processTree, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return processTree{}, err
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		windows.CloseHandle(job)
		return processTree{}, err
	}
	return processTree{job: job}, nil
}

func (tree *processTree) attach(cmd *exec.Cmd) error {
	process, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(process)
	return windows.AssignProcessToJobObject(tree.job, process)
}
func (tree *processTree) kill() error {
	if tree.job == 0 {
		return nil
	}
	return windows.TerminateJobObject(tree.job, 1)
}
func (tree *processTree) close() error {
	if tree.job == 0 {
		return nil
	}
	err := windows.CloseHandle(tree.job)
	tree.job = 0
	return err
}

func nativeHost() (hostEvidence, error) {
	var info [64]byte // SYSTEM_INFO fits on every supported pointer width.
	proc := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetNativeSystemInfo")
	if err := proc.Find(); err != nil {
		return hostEvidence{}, err
	}
	proc.Call(uintptr(unsafe.Pointer(&info[0])))
	native := map[uint16]string{0: "386", 9: "amd64", 12: "arm64"}[binary.LittleEndian.Uint16(info[:2])]
	if native == "" {
		return hostEvidence{}, fmt.Errorf("unsupported native Windows processor architecture")
	}
	version := windows.RtlGetVersion()
	return hostEvidence{DriverArch: runtime.GOARCH, NativeArch: native, Version: fmt.Sprintf("%d.%d.%d", version.MajorVersion, version.MinorVersion, version.BuildNumber)}, nil
}
