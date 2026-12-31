package main

import (
	"encoding/json"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"strings"
)

type caseResult struct {
	Transport       string `json:"transport"`
	Mode            string `json:"implant_mode"`
	Compression     string `json:"compression"`
	SyscallMode     string `json:"syscall_mode"`
	Status          string `json:"status"`
	DurationMS      int64  `json:"duration_ms"`
	Detail          string `json:"detail,omitempty"`
	LibrarySHA256   string `json:"library_sha256,omitempty"`
	PayloadSHA256   string `json:"payload_sha256,omitempty"`
	PayloadBytes    int64  `json:"payload_bytes,omitempty"`
	ImplantName     string `json:"implant_name,omitempty"`
	PID             int    `json:"pid,omitempty"`
	PingNonce       int32  `json:"ping_nonce,omitempty"`
	Unloaded        bool   `json:"unloaded,omitempty"`
	LibraryBaseline string `json:"library_baseline,omitempty"`
	baseline        *libraryBaselineResult
}

type hostEvidence struct {
	DriverArch string `json:"driver_arch"`
	NativeArch string `json:"native_arch"`
	Version    string `json:"windows_version"`
}

var reportEnvironment hostEvidence

func (c caseResult) name() string {
	return c.Transport + "-" + c.Mode + "-" + c.Compression
}

func matrixCases(transports, modes string) ([]caseResult, error) {
	selectedTransports, err := selection(transports, []string{"mtls", "http"})
	if err != nil {
		return nil, fmt.Errorf("transports: %w", err)
	}
	selectedModes, err := selection(modes, []string{"session", "beacon"})
	if err != nil {
		return nil, fmt.Errorf("implant modes: %w", err)
	}
	var cases []caseResult
	for _, transport := range selectedTransports {
		for _, mode := range selectedModes {
			for _, compression := range []string{"raw", "aplib", "raw-random", "aplib-random", "header", "decoy", "native", "sections", "sections-aplib", "sections-random", "sections-aplib-random", "scrub", "native-scrub", "unload", "unload-release", "native-unload", "unload-secured"} {
				cases = append(cases, caseResult{Transport: transport, Mode: mode, Compression: compression, SyscallMode: syscallMode(compression), Status: "not_run"})
			}
		}
	}
	return cases, nil
}

func selection(value string, allowed []string) ([]string, error) {
	seen := make(map[string]bool)
	var selected []string
	for _, name := range strings.Split(value, ",") {
		name = strings.TrimSpace(name)
		valid := false
		for _, candidate := range allowed {
			valid = valid || name == candidate
		}
		if !valid || seen[name] {
			return nil, fmt.Errorf("invalid or duplicate value %q; choose from %s", name, strings.Join(allowed, ","))
		}
		seen[name] = true
		selected = append(selected, name)
	}
	return selected, nil
}

func countCases(cases []caseResult) (passed, failed, notRun int) {
	for _, c := range cases {
		switch c.Status {
		case "pass":
			passed++
		case "fail":
			failed++
		default:
			notRun++
		}
	}
	return
}

func matrixError(cases []caseResult) error {
	passed, failed, notRun := countCases(cases)
	if len(cases) == 0 || passed != len(cases) {
		return fmt.Errorf("%d/%d cases passed (%d failed, %d not run)", passed, len(cases), failed, notRun)
	}
	baselines := summarizeLibraryBaselines(cases)
	if baselines.Enabled && baselines.Passed != baselines.Required {
		return fmt.Errorf("%d/%d ordinary DLL controls passed (%d failed, %d not run)", baselines.Passed, baselines.Required, baselines.Failed, baselines.NotRun)
	}
	return nil
}

func writeReport(dir, arch string, cases []caseResult) error {
	return writeReportWithError(dir, arch, cases, nil)
}

func writeReportWithError(dir, arch string, cases []caseResult, runErr error) error {
	passed, failed, notRun := countCases(cases)
	baselines := summarizeLibraryBaselines(cases)
	status := "pass"
	detail := ""
	if runErr != nil {
		detail = runErr.Error()
	}
	if runErr != nil || matrixError(cases) != nil {
		status = "fail"
	}
	report := struct {
		SchemaVersion    int                    `json:"schema_version"`
		OS               string                 `json:"os"`
		Arch             string                 `json:"arch"`
		Required         int                    `json:"required"`
		Passed           int                    `json:"passed"`
		Failed           int                    `json:"failed"`
		NotRun           int                    `json:"not_run"`
		Cases            []caseResult           `json:"cases"`
		Environment      hostEvidence           `json:"environment"`
		SliverRevision   string                 `json:"sliver_revision"`
		Status           string                 `json:"status"`
		Error            string                 `json:"error,omitempty"`
		LibraryBaselines libraryBaselineSummary `json:"library_baselines"`
	}{1, "windows", arch, len(cases), passed, failed, notRun, cases, reportEnvironment, strings.TrimSpace(sliverRevision), status, detail, baselines}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "coverage.json"), append(data, '\n'), 0o600); err != nil {
		return err
	}
	var md strings.Builder
	fmt.Fprintf(&md, "# Sliver E2E: windows/%s\n\n%d/%d passed; %d failed; %d not run.\n\n", arch, passed, len(cases), failed, notRun)
	fmt.Fprintf(&md, "Windows %s; native architecture %s; driver %s. Overall status: %s.\n\n", reportEnvironment.Version, reportEnvironment.NativeArch, reportEnvironment.DriverArch, status)
	if detail != "" {
		fmt.Fprintf(&md, "Run error: %s\n\n", html.EscapeString(detail))
	}
	md.WriteString("Each passing case registered and returned the exact Ping nonce. Encoders are outside this matrix.\n\n")
	md.WriteString("| Transport | Mode | Compression | Syscalls | Result | Time (ms) | Detail |\n|---|---|---|---|---|---:|---|\n")
	escape := strings.NewReplacer("|", "\\|", "\r", "", "\n", "<br>")
	for _, c := range cases {
		fmt.Fprintf(&md, "| %s | %s | %s | %s | %s | %d | %s |\n", c.Transport, c.Mode, c.Compression, c.SyscallMode,
			strings.ToUpper(c.Status), c.DurationMS, escape.Replace(html.EscapeString(c.Detail)))
	}
	if baselines.Enabled {
		fmt.Fprintf(&md, "\n## Ordinary LoadLibrary controls\n\n%d/%d passed; %d failed; %d not run. These controls are separate from the %d converted cases.\n\n", baselines.Passed, baselines.Required, baselines.Failed, baselines.NotRun, len(cases))
		md.WriteString("| Transport | Mode | Result | PID | Time (ms) | Detail |\n|---|---|---|---:|---:|---|\n")
		for _, b := range baselines.Cases {
			fmt.Fprintf(&md, "| %s | %s | %s | %d | %d | %s |\n", b.Transport, b.Mode, strings.ToUpper(b.Status), b.PID, b.DurationMS, escape.Replace(html.EscapeString(b.Detail)))
		}
	} else {
		md.WriteString("\nOrdinary LoadLibrary controls were explicitly disabled.\n")
	}
	return os.WriteFile(filepath.Join(dir, "coverage.md"), []byte(md.String()), 0o600)
}
