package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMatrixCoverage(t *testing.T) {
	cases, err := matrixCases("mtls,http", "session,beacon")
	if err != nil || len(cases) != 68 {
		t.Fatalf("matrix: %d cases, %v", len(cases), err)
	}
	seen := make(map[string]bool)
	direct, legacy := 0, 0
	for _, c := range cases {
		if seen[c.name()] || c.Status != "not_run" || c.SyscallMode != syscallMode(c.Compression) {
			t.Fatalf("duplicate, already completed, or wrong syscall mode case: %+v", c)
		}
		seen[c.name()] = true
		if c.SyscallMode == "legacy" {
			legacy++
		} else {
			direct++
		}
	}
	if direct != 52 || legacy != 16 {
		t.Fatalf("direct/legacy profile counts = %d/%d, want 52/16", direct, legacy)
	}
	for _, name := range []string{"mtls-session-raw", "mtls-session-aplib", "http-beacon-aplib", "mtls-session-raw-random", "http-beacon-aplib-random", "mtls-session-header", "mtls-session-decoy", "http-beacon-native", "mtls-session-sections", "http-beacon-sections-aplib-random", "mtls-session-scrub", "http-beacon-native-scrub", "http-beacon-unload", "mtls-session-unload-release", "http-beacon-native-unload", "mtls-session-unload-secured"} {
		if !seen[name] {
			t.Errorf("missing %s", name)
		}
	}
	filtered, err := matrixCases("http", "beacon")
	if err != nil || len(filtered) != 17 || filtered[0].Compression != "raw" || filtered[1].Compression != "aplib" || filtered[2].Compression != "raw-random" || filtered[3].Compression != "aplib-random" || filtered[4].Compression != "header" || filtered[5].Compression != "decoy" || filtered[6].Compression != "native" || filtered[7].Compression != "sections" || filtered[8].Compression != "sections-aplib" || filtered[9].Compression != "sections-random" || filtered[10].Compression != "sections-aplib-random" || filtered[11].Compression != "scrub" || filtered[12].Compression != "native-scrub" || filtered[13].Compression != "unload" || filtered[14].Compression != "unload-release" || filtered[15].Compression != "native-unload" || filtered[16].Compression != "unload-secured" {
		t.Fatalf("filter must retain every runtime profile: %+v, %v", filtered, err)
	}
	for _, invalid := range []string{"", "mtls,mtls", "dns", "wg", "mtls,"} {
		if _, err := matrixCases(invalid, "session"); err == nil {
			t.Errorf("accepted invalid transport selection %q", invalid)
		}
	}
	if _, err := matrixCases("mtls", "interactive"); err == nil {
		t.Error("accepted invalid implant mode")
	}
}

func TestMatrixRequiresEveryCaseToPass(t *testing.T) {
	cases, _ := matrixCases("mtls", "session")
	for _, statuses := range [][2]string{{"pass", "not_run"}, {"fail", "pass"}, {"pass", "unknown"}} {
		cases[0].Status, cases[1].Status = statuses[0], statuses[1]
		if matrixError(cases) == nil {
			t.Errorf("accepted incomplete matrix %v", statuses)
		}
	}
	for i := range cases {
		cases[i].Status = "pass"
	}
	if err := matrixError(cases); err != nil {
		t.Fatal(err)
	}
	if matrixError(nil) == nil {
		t.Error("accepted an empty matrix")
	}
}

func TestCoverageRetainsFailuresAndMissingCases(t *testing.T) {
	cases, _ := matrixCases("mtls,http", "session,beacon")
	cases[0].Status = "pass"
	cases[1].Status, cases[1].Detail = "fail", "runner | exited\n<unexpected>"
	dir := t.TempDir()
	if err := writeReport(dir, "amd64", cases); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "coverage.json"))
	if err != nil {
		t.Fatal(err)
	}
	var report struct {
		Required int          `json:"required"`
		Passed   int          `json:"passed"`
		Failed   int          `json:"failed"`
		NotRun   int          `json:"not_run"`
		Cases    []caseResult `json:"cases"`
	}
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	if report.Required != 68 || report.Passed != 1 || report.Failed != 1 || report.NotRun != 66 || len(report.Cases) != 68 {
		t.Fatalf("incorrect coverage: %+v", report)
	}
	md, err := os.ReadFile(filepath.Join(dir, "coverage.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(md), "runner \\| exited<br>&lt;unexpected&gt;") {
		t.Fatalf("failure detail is not safely preserved in the table: %s", md)
	}
}
