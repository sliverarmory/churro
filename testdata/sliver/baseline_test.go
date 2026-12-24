package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/commonpb"
)

func TestLibraryBaselineRunsOncePerDLL(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "failure"}[fail], func(t *testing.T) {
			cases, _ := matrixCases("mtls", "session")
			prepareLibraryBaselines(cases, true)
			if cases[0].baseline != cases[1].baseline || cases[0].LibraryBaseline != "mtls-session" {
				t.Fatal("compression cases do not share a DLL control")
			}
			calls := 0
			for i := range cases {
				err := ensureLibraryBaseline(cases[i].baseline, func() error {
					calls++
					if fail {
						return errors.New("native control failed")
					}
					return nil
				})
				if (err != nil) != fail {
					t.Fatalf("failure=%t error=%v", fail, err)
				}
			}
			if calls != 1 {
				t.Fatalf("ran DLL control %d times", calls)
			}
			summary := summarizeLibraryBaselines(cases)
			if summary.Required != 1 || summary.NotRun != 0 || !summary.Enabled {
				t.Fatalf("bad control totals: %+v", summary)
			}
			if fail && summary.Failed != 1 || !fail && summary.Passed != 1 {
				t.Fatalf("lost control outcome: %+v", summary)
			}
		})
	}
}

func TestFailedLibraryBaselinePreventsConversion(t *testing.T) {
	cases, _ := matrixCases("http", "beacon")
	prepareLibraryBaselines(cases, true)
	cases[0].baseline.Status, cases[0].baseline.Detail = "fail", "ordinary DLL registration timed out"
	work, logs := t.TempDir(), t.TempDir()
	response := &clientpb.Generate{ImplantName: "control-test", File: &commonpb.File{Name: "test.dll", Data: []byte("test bytes never executed")}}
	builds := map[string]*generatedDLL{"http-beacon": {response: response}}
	for i := range cases {
		err := runCase(context.Background(), options{arch: "386", logDir: logs, churro: "must-not-execute", runner: "must-not-execute"}, nil, nil,
			&listener{transport: "http"}, nil, work, work, &cases[i], builds)
		if err == nil || !strings.Contains(err.Error(), "LoadLibrary baseline http-beacon failed") {
			t.Fatalf("converted case did not fail on native control: %v", err)
		}
		if cases[i].PID != 0 {
			t.Fatal("started converted runner after failed control")
		}
		if _, err := os.Stat(filepath.Join(logs, cases[i].name(), "conversion.log")); !os.IsNotExist(err) {
			t.Fatalf("conversion ran after failed control: %v", err)
		}
	}
}

func TestBaselineReportKeepsSeparateRequiredCounts(t *testing.T) {
	cases, _ := matrixCases("mtls,http", "session,beacon")
	prepareLibraryBaselines(cases, true)
	for i := range cases {
		cases[i].Status = "pass"
	}
	if matrixError(cases) == nil {
		t.Fatal("accepted converted passes without native controls")
	}
	dir := t.TempDir()
	if err := writeReport(dir, "386", cases); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "coverage.json"))
	if err != nil {
		t.Fatal(err)
	}
	var report struct {
		Required  int                    `json:"required"`
		Passed    int                    `json:"passed"`
		Status    string                 `json:"status"`
		Baselines libraryBaselineSummary `json:"library_baselines"`
	}
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	if report.Required != 16 || report.Passed != 16 || report.Status != "fail" || !report.Baselines.Enabled || report.Baselines.Required != 4 || report.Baselines.NotRun != 4 || len(report.Baselines.Cases) != 4 {
		t.Fatalf("incorrect separate totals: %+v", report)
	}
	prepareLibraryBaselines(cases, false)
	if matrixError(cases) != nil {
		t.Fatal("explicit diagnostic opt-out did not disable controls")
	}
	if summary := summarizeLibraryBaselines(cases); summary.Enabled || summary.Required != 0 || len(summary.Cases) != 0 {
		t.Fatalf("controls silently present after opt-out: %+v", summary)
	}
	for _, c := range cases {
		if c.LibraryBaseline != "" || c.baseline != nil {
			t.Fatal("stale control link after opt-out")
		}
	}
}
