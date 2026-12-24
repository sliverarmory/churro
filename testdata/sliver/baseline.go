package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/bishopfox/sliver/protobuf/rpcpb"
)

type libraryBaselineResult struct {
	Transport     string `json:"transport"`
	Mode          string `json:"implant_mode"`
	Status        string `json:"status"`
	DurationMS    int64  `json:"duration_ms"`
	Detail        string `json:"detail,omitempty"`
	LibrarySHA256 string `json:"library_sha256,omitempty"`
	ImplantName   string `json:"implant_name,omitempty"`
	PID           int    `json:"pid,omitempty"`
	PingNonce     int32  `json:"ping_nonce,omitempty"`
}

type libraryBaselineSummary struct {
	Enabled  bool                     `json:"enabled"`
	Required int                      `json:"required"`
	Passed   int                      `json:"passed"`
	Failed   int                      `json:"failed"`
	NotRun   int                      `json:"not_run"`
	Cases    []*libraryBaselineResult `json:"cases"`
}

func prepareLibraryBaselines(cases []caseResult, enabled bool) {
	byLibrary := make(map[string]*libraryBaselineResult)
	for i := range cases {
		c := &cases[i]
		c.LibraryBaseline, c.baseline = "", nil
		if !enabled {
			continue
		}
		key := c.Transport + "-" + c.Mode
		if byLibrary[key] == nil {
			byLibrary[key] = &libraryBaselineResult{Transport: c.Transport, Mode: c.Mode, Status: "not_run"}
		}
		c.LibraryBaseline, c.baseline = key, byLibrary[key]
	}
}

func summarizeLibraryBaselines(cases []caseResult) libraryBaselineSummary {
	result := libraryBaselineSummary{Cases: make([]*libraryBaselineResult, 0)}
	seen := make(map[string]bool)
	for _, c := range cases {
		if c.baseline == nil || seen[c.LibraryBaseline] {
			continue
		}
		seen[c.LibraryBaseline] = true
		result.Enabled = true
		result.Required++
		result.Cases = append(result.Cases, c.baseline)
		switch c.baseline.Status {
		case "pass":
			result.Passed++
		case "fail":
			result.Failed++
		default:
			result.NotRun++
		}
	}
	return result
}

// All compression and randomization cases share this control result. A failed
// native-library control fails all four cases; it is never retried or hidden by a
// successful conversion. The callback returns only after runner cleanup.
func ensureLibraryBaseline(b *libraryBaselineResult, execute func() error) error {
	if b == nil {
		return nil
	}
	if b.Status == "not_run" {
		started := time.Now()
		b.Status = "running"
		err := execute()
		b.DurationMS = time.Since(started).Milliseconds()
		b.Status = "pass"
		if err != nil {
			b.Status, b.Detail = "fail", err.Error()
		}
	}
	if b.Status != "pass" {
		return fmt.Errorf("LoadLibrary baseline %s-%s failed: %s", b.Transport, b.Mode, b.Detail)
	}
	return nil
}

func runLibraryBaseline(ctx context.Context, opts options, rpc rpcpb.SliverRPCClient, server *process, l *listener, env []string, library string, b *libraryBaselineResult) (resultErr error) {
	name := b.Transport + "-" + b.Mode + "-library-baseline"
	logDir := filepath.Join(opts.logDir, "logs", name)
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		return err
	}
	runner, err := startProcess(ctx, env, filepath.Join(logDir, "runner.log"), opts.runner, "--library", library, "--wait")
	if err != nil {
		return fmt.Errorf("execute ordinary DLL: %w", err)
	}
	defer func() { resultErr = errors.Join(resultErr, runner.stop()) }()
	b.PID = runner.cmd.Process.Pid
	connectCtx, cancel := context.WithTimeout(ctx, opts.sessionTimeout)
	target, err := waitForTarget(connectCtx, rpc, server, runner, l, b.ImplantName, opts.arch, b.Mode)
	cancel()
	if err != nil {
		return fmt.Errorf("ordinary DLL registration: %w", err)
	}
	if err := pingTarget(ctx, rpc, server, runner, target); err != nil {
		return fmt.Errorf("ordinary DLL Ping: %w", err)
	}
	b.PingNonce = pingNonce
	fmt.Printf("LoadLibrary control windows/%s %s PID %d registered and matched Ping nonce\n", opts.arch, name, b.PID)
	return nil
}
