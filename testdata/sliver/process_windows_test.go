//go:build windows

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestManagedProcessHelper(t *testing.T) {
	switch os.Getenv("CHURRO_MANAGED_HELPER") {
	case "exit":
		os.Exit(0)
	case "sleep":
		time.Sleep(time.Minute)
		os.Exit(0)
	case "parent":
		child := exec.Command(os.Args[0], "-test.run=^TestManagedProcessHelper$")
		child.Env = append(os.Environ(), "CHURRO_MANAGED_HELPER=sleep")
		if child.Start() != nil {
			os.Exit(2)
		}
		if os.WriteFile(os.Getenv("CHURRO_MANAGED_PIDFILE"), []byte(strconv.Itoa(child.Process.Pid)), 0o600) != nil {
			os.Exit(3)
		}
		os.Exit(0)
	}
}

func TestManagedProcessCleanup(t *testing.T) {
	dir := t.TempDir()
	env := append(os.Environ(), "CHURRO_MANAGED_HELPER=exit")
	if err := runCommand(context.Background(), 10*time.Second, env, filepath.Join(dir, "success.log"), os.Args[0], "-test.run=^TestManagedProcessHelper$"); err != nil {
		t.Fatalf("successful exit became cleanup error: %v", err)
	}
	env = append(os.Environ(), "CHURRO_MANAGED_HELPER=sleep")
	if err := runCommand(context.Background(), 300*time.Millisecond, env, filepath.Join(dir, "timeout.log"), os.Args[0], "-test.run=^TestManagedProcessHelper$"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timeout: %v", err)
	}
}

func TestManagedProcessCleansChildrenAfterParentExit(t *testing.T) {
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "child.pid")
	env := append(os.Environ(), "CHURRO_MANAGED_HELPER=parent", "CHURRO_MANAGED_PIDFILE="+pidFile)
	if err := runCommand(context.Background(), 10*time.Second, env, filepath.Join(dir, "parent.log"), os.Args[0], "-test.run=^TestManagedProcessHelper$"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(string(data))
	if err != nil {
		t.Fatal(err)
	}
	child, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_TERMINATE, false, uint32(pid))
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		return
	} // Already removed.
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(child)
	status, err := windows.WaitForSingleObject(child, 5000)
	if err != nil || status != windows.WAIT_OBJECT_0 {
		_ = windows.TerminateProcess(child, 1)
		t.Fatalf("child survived job cleanup: wait=%d error=%v", status, err)
	}
}
