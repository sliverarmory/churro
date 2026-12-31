package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bishopfox/sliver/protobuf/clientpb"
)

func TestNativeTargetProof(t *testing.T) {
	for _, tc := range []struct {
		driver, native, target string
		valid                  bool
	}{
		{"amd64", "amd64", "amd64", true}, {"amd64", "amd64", "386", true},
		{"arm64", "arm64", "arm64", true}, {"amd64", "arm64", "amd64", false},
		{"amd64", "amd64", "arm64", false}, {"386", "amd64", "386", false},
	} {
		if err := validateTarget("windows", tc.driver, tc.native, tc.target); (err == nil) != tc.valid {
			t.Errorf("%+v: %v", tc, err)
		}
	}
	if validateTarget("linux", "amd64", "amd64", "amd64") == nil {
		t.Fatal("accepted non-Windows execution")
	}
}

func TestNativeCompilerIsolation(t *testing.T) {
	root := filepath.Join(t.TempDir(), "directory with spaces")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SLIVER_ROOT_DIR", "unrelated-existing-server")
	t.Setenv("SLIVER_WINDOWS_CC_32", "unrelated-compiler")
	t.Setenv("GOENV", "unrelated-env")
	env, err := isolatedEnv(filepath.Join(root, "server"), filepath.Join(root, "client"), "amd64")
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(env, "\n")
	if strings.Contains(joined, "unrelated-") {
		t.Fatal("inherited unrelated server/compiler settings")
	}
	data, err := os.ReadFile(filepath.Join(root, "go.env"))
	if err != nil {
		t.Fatal(err)
	}
	want := `CC="` + filepath.ToSlash(filepath.Join(root, "server", "zig", "zig.exe")) + `" cc -target x86_64-windows-gnu`
	if !strings.Contains(string(data), want) {
		t.Fatalf("unquoted native compiler: %q", data)
	}
	if !strings.Contains(joined, "SLIVER_CC_32=") || !strings.Contains(joined, "cc -target x86-windows-gnu") {
		t.Fatal("missing 386 compiler override")
	}
}

func TestDirectAndLegacyConversionArguments(t *testing.T) {
	cases, err := matrixCases("mtls", "session")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		args := conversionArguments(c.Compression, "sliver.dll", "sliver.bin")
		legacy := slices.Contains(args, "--disable-direct-syscalls")
		if legacy != legacySyscallProfile(c.Compression) {
			t.Errorf("%s direct disable argument = %t, syscall mode %s: %v", c.Compression, legacy, c.SyscallMode, args)
		}
		if c.SyscallMode == "legacy" && !legacy || c.SyscallMode == "direct" && legacy {
			t.Errorf("%s report and CLI syscall modes disagree: %v", c.Compression, args)
		}
		if len(args) < 2 || args[len(args)-1] != "sliver.dll" || args[0] != "--call-export" || args[1] != "StartW" {
			t.Errorf("%s conversion arguments changed unexpectedly: %v", c.Compression, args)
		}
	}
}

func TestKillTaskDelivered(t *testing.T) {
	for _, tc := range []struct {
		name      string
		task      *clientpb.BeaconTask
		delivered bool
		valid     bool
	}{
		{"pending", &clientpb.BeaconTask{BeaconID: "beacon", Description: "KillReq", State: "pending"}, false, true},
		{"sent", &clientpb.BeaconTask{BeaconID: "beacon", Description: "KillReq", State: "sent", SentAt: 1}, true, true},
		{"sent without timestamp", &clientpb.BeaconTask{BeaconID: "beacon", Description: "KillReq", State: "sent"}, false, false},
		{"completed", &clientpb.BeaconTask{BeaconID: "beacon", Description: "KillReq", State: "completed", CompletedAt: 1}, true, true},
		{"wrong beacon", &clientpb.BeaconTask{BeaconID: "other", Description: "KillReq", State: "pending"}, false, false},
		{"canceled", &clientpb.BeaconTask{BeaconID: "beacon", Description: "KillReq", State: "canceled"}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			delivered, err := killTaskDelivered(tc.task, "beacon")
			if delivered != tc.delivered || (err == nil) != tc.valid {
				t.Fatalf("delivered=%t err=%v", delivered, err)
			}
		})
	}
}

func TestUnloadLogComplete(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runner.log")
	complete := "CHURRO_RUNNER_RETURNED=0\r\nCHURRO_UNLOAD_BEGIN\r\nCHURRO_UNLOAD_END=0\r\nCHURRO_UNLOAD_AGAIN=1\r\nCHURRO_HANDLER_REMOVED\r\nCHURRO_BUFFER_FREED\r\n"
	for _, tc := range []struct {
		log      string
		complete bool
		valid    bool
	}{
		{"", false, true},
		{complete, true, true},
		{strings.Replace(complete, "CHURRO_RUNNER_RETURNED=0", "CHURRO_UNLOAD_ASYNC=1", 1), true, true},
		{complete + "CHURRO_UNLOAD_END=0\n", false, false},
		{strings.Replace(complete, "CHURRO_UNLOAD_AGAIN=1", "CHURRO_UNLOAD_AGAIN=0", 1), false, true},
	} {
		if err := os.WriteFile(path, []byte(tc.log), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := unloadLogComplete(path)
		if got != tc.complete || (err == nil) != tc.valid {
			t.Errorf("log %q: complete=%v err=%v", tc.log, got, err)
		}
	}
}

func TestReportCannotHideCleanupFailure(t *testing.T) {
	cases, _ := matrixCases("mtls", "session")
	for i := range cases {
		cases[i].Status = "pass"
	}
	dir := t.TempDir()
	if err := writeReportWithError(dir, "amd64", cases, errors.New("process cleanup failed")); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "coverage.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"status": "fail"`) || !strings.Contains(string(data), `"error": "process cleanup failed"`) {
		t.Fatalf("cleanup failure not reported: %s", data)
	}
}
