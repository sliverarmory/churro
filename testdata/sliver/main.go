// Adapted from Malasada's isolated Sliver E2E driver (GPL-3.0).
// Build inside a disposable pinned Sliver snapshot, outside Churro's Go module.
package main

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	clientassets "github.com/bishopfox/sliver/client/assets"
	clienttransport "github.com/bishopfox/sliver/client/transport"
	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/commonpb"
	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"github.com/bishopfox/sliver/protobuf/sliverpb"
)

//go:embed revision
var sliverRevision string

type options struct {
	server, churro, runner, arch, logDir    string
	transports, modes                       string
	timeout, startupTimeout, sessionTimeout time.Duration
	libraryBaseline                         bool
}

func main() {
	var opts options
	flag.StringVar(&opts.server, "server", "", "Sliver server executable")
	flag.StringVar(&opts.churro, "churro", "", "churro CLI built from this checkout")
	flag.StringVar(&opts.runner, "runner", "", "native testdata/runner executable")
	flag.StringVar(&opts.arch, "arch", "", "target Windows architecture: 386, amd64, or arm64")
	flag.StringVar(&opts.logDir, "log-dir", "", "directory for diagnostic logs")
	flag.StringVar(&opts.transports, "transports", "mtls,http", "comma-separated transports")
	flag.StringVar(&opts.modes, "implant-modes", "session,beacon", "comma-separated implant modes")
	flag.BoolVar(&opts.libraryBaseline, "library-baseline", true, "require an ordinary LoadLibrary registration/Ping control for each generated DLL")
	flag.DurationVar(&opts.timeout, "timeout", 60*time.Minute, "overall test timeout")
	flag.DurationVar(&opts.startupTimeout, "startup-timeout", 10*time.Minute, "daemon startup timeout")
	flag.DurationVar(&opts.sessionTimeout, "session-timeout", 3*time.Minute, "implant connection timeout")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, opts); err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: Sliver E2E: %v\n", err)
		for _, name := range []string{"server.log", "operator.log"} {
			printLogTail(filepath.Join(opts.logDir, name))
		}
		os.Exit(1)
	}
}

func run(parent context.Context, opts options) (resultErr error) {
	if opts.timeout <= 0 || opts.startupTimeout <= 0 || opts.sessionTimeout <= 0 {
		return errors.New("timeouts must be positive")
	}
	for _, path := range []string{opts.server, opts.churro, opts.runner, opts.logDir} {
		if !filepath.IsAbs(path) {
			return fmt.Errorf("executable and log paths must be absolute: %q", path)
		}
	}
	if err := os.MkdirAll(opts.logDir, 0o700); err != nil {
		return err
	}
	cases, err := matrixCases(opts.transports, opts.modes)
	if err != nil {
		return err
	}
	prepareLibraryBaselines(cases, opts.libraryBaseline)
	// Even startup failures produce a report with every expected case visible.
	defer func() {
		resultErr = errors.Join(resultErr, writeReportWithError(opts.logDir, opts.arch, cases, resultErr))
	}()
	host, err := nativeHost()
	if err != nil {
		return err
	}
	reportEnvironment = host
	if err := validateTarget(runtime.GOOS, runtime.GOARCH, host.NativeArch, opts.arch); err != nil {
		return err
	}
	for _, path := range []string{opts.server, opts.churro, opts.runner} {
		if stat, err := os.Stat(path); err != nil || !stat.Mode().IsRegular() {
			return fmt.Errorf("executable must be a regular file: %s (%v)", path, err)
		}
	}
	ctx, cancel := context.WithTimeout(parent, opts.timeout)
	defer cancel()
	work, err := os.MkdirTemp("", "churro-sliver-")
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, os.RemoveAll(work)) }()
	// Credentials, build products, and the server database never enter logDir.
	serverRoot, clientRoot := filepath.Join(work, "server"), filepath.Join(work, "client")
	for _, dir := range []string{serverRoot, clientRoot} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			return err
		}
	}
	env, err := isolatedEnv(serverRoot, clientRoot, runtime.GOARCH)
	if err != nil {
		return err
	}
	grpcPort, err := unusedPort()
	if err != nil {
		return err
	}
	server, err := startProcess(ctx, env, filepath.Join(opts.logDir, "server.log"), opts.server,
		"daemon", "--lhost", "127.0.0.1", "--lport", fmt.Sprint(grpcPort), "--force", "--enable-wg=false")
	if err != nil {
		return fmt.Errorf("start server: %w", err)
	}
	defer func() { resultErr = errors.Join(resultErr, server.stop()) }()
	startupCtx, startupCancel := context.WithTimeout(ctx, opts.startupTimeout)
	err = waitForTCP(startupCtx, grpcPort, server)
	startupCancel()
	if err != nil {
		return fmt.Errorf("wait for daemon: %w", err)
	}
	profile := filepath.Join(work, "operator.cfg")
	if err := runCommand(ctx, 2*time.Minute, env, filepath.Join(opts.logDir, "operator.log"), opts.server,
		"operator", "--name", "churro-e2e", "--lhost", "127.0.0.1", "--lport", fmt.Sprint(grpcPort),
		"--permissions", "all", "--save", profile); err != nil {
		return fmt.Errorf("create operator config: %w", err)
	}
	config, err := clientassets.ReadConfig(profile)
	if err != nil {
		return fmt.Errorf("read operator config: %w", err)
	}
	rpc, conn, err := clienttransport.MTLSConnect(config)
	if err != nil {
		return fmt.Errorf("connect operator: %w", err)
	}
	defer clienttransport.CloseGRPCConnection(conn)
	rpcCtx, rpcCancel := context.WithTimeout(ctx, 20*time.Second)
	version, err := rpc.GetVersion(rpcCtx, &commonpb.Empty{})
	rpcCancel()
	if err != nil {
		return fmt.Errorf("query server: %w", err)
	}
	if version == nil || version.OS != "windows" || version.Arch != runtime.GOARCH {
		return fmt.Errorf("server must match the native Windows driver: got %v", version)
	}

	listeners := make(map[string]*listener)
	listenerErrors := make(map[string]error)
	defer func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanupCancel()
		for _, l := range listeners {
			_, cleanupErr := rpc.KillJob(cleanupCtx, &clientpb.KillJobReq{ID: l.jobID})
			resultErr = errors.Join(resultErr, cleanupErr)
		}
	}()
	builds := make(map[string]*generatedDLL)
	for i := range cases {
		if err := ctx.Err(); err != nil {
			return errors.Join(err, matrixError(cases))
		}
		c := &cases[i]
		started := time.Now()
		l, exists := listeners[c.Transport]
		if !exists && listenerErrors[c.Transport] == nil {
			l, err = startListener(ctx, rpc, server, c.Transport)
			if err != nil {
				listenerErrors[c.Transport] = err
			} else {
				listeners[c.Transport] = l
			}
		}
		caseErr := listenerErrors[c.Transport]
		if caseErr == nil {
			caseErr = runCase(ctx, opts, rpc, server, l, env, work, serverRoot, c, builds)
		}
		c.DurationMS = time.Since(started).Milliseconds()
		c.Status = "pass"
		if caseErr != nil {
			c.Status, c.Detail = "fail", caseErr.Error()
			fmt.Fprintf(os.Stderr, "FAIL: windows/%s %s: %v\n", opts.arch, c.name(), caseErr)
			for _, name := range []string{"conversion.log", "runner.log"} {
				printLogTail(filepath.Join(opts.logDir, "logs", c.name(), name))
			}
		} else {
			fmt.Printf("PASS: windows/%s %s registration and ping\n", opts.arch, c.name())
		}
		// Preserve completed results if the job is interrupted during a later case.
		if err := writeReport(opts.logDir, opts.arch, cases); err != nil {
			return err
		}
	}
	if err := matrixError(cases); err != nil {
		return err
	}
	fmt.Printf("PASS: windows/%s all %d Sliver matrix cases\n", opts.arch, len(cases))
	return nil
}

type generatedDLL struct {
	response *clientpb.Generate
	err      error
}

func runCase(ctx context.Context, opts options, rpc rpcpb.SliverRPCClient, server *process, l *listener, env []string, work, serverRoot string, c *caseResult, builds map[string]*generatedDLL) (resultErr error) {
	caseDir := filepath.Join(work, c.name())
	logDir := filepath.Join(opts.logDir, "logs", c.name())
	for _, dir := range []string{caseDir, logDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	defer os.RemoveAll(caseDir)
	key := c.Transport + "-" + c.Mode
	built := builds[key]
	if built == nil {
		built = &generatedDLL{}
		builds[key] = built
		config, err := implantConfig(opts.arch, c.Mode, l)
		if err != nil {
			built.err = err
		} else {
			fmt.Printf("Generating windows/%s %s shared library for %s\n", opts.arch, key, l.c2URL)
			buildCtx, buildCancel := context.WithTimeout(ctx, 20*time.Minute)
			built.response, built.err = rpc.Generate(buildCtx, &clientpb.GenerateReq{Name: "churro-" + opts.arch + "-" + key, Config: config})
			buildCancel()
		}
	}
	if built.err != nil {
		_ = os.WriteFile(filepath.Join(logDir, "compiler.log"), []byte(compilerErrors(serverRoot)), 0o600)
		return fmt.Errorf("generate shared library: %w", built.err)
	}
	generated := built.response
	if generated == nil || generated.File == nil || len(generated.File.Data) == 0 || generated.ImplantName == "" {
		return errors.New("Sliver returned an empty shared library or implant name")
	}
	if !strings.EqualFold(filepath.Ext(generated.File.Name), ".dll") {
		return fmt.Errorf("Generate returned %q, want .dll", generated.File.Name)
	}
	c.ImplantName = generated.ImplantName
	c.LibrarySHA256 = fmt.Sprintf("%x", sha256.Sum256(generated.File.Data))
	library, blob := filepath.Join(caseDir, "sliver.dll"), filepath.Join(caseDir, "sliver.bin")
	if err := os.WriteFile(library, generated.File.Data, 0o600); err != nil {
		return err
	}
	if c.baseline != nil {
		c.baseline.ImplantName, c.baseline.LibrarySHA256 = c.ImplantName, c.LibrarySHA256
		if err := ensureLibraryBaseline(c.baseline, func() error {
			return runLibraryBaseline(ctx, opts, rpc, server, l, env, library, c.baseline)
		}); err != nil {
			printLogTail(filepath.Join(opts.logDir, "logs", key+"-library-baseline", "runner.log"))
			return err
		}
	}
	// Requesting Sliver SHELLCODE would select Sliver's own backend. Always use
	// this checkout's CLI to convert the generated shared library instead.
	args := conversionArguments(c.Compression, library, blob)
	if err := runCommand(ctx, 3*time.Minute, env, filepath.Join(logDir, "conversion.log"), opts.churro, args...); err != nil {
		return fmt.Errorf("convert shared library: %w", err)
	}
	file, err := os.Open(blob)
	if err != nil {
		return err
	}
	hash := sha256.New()
	c.PayloadBytes, err = io.Copy(hash, file)
	file.Close()
	if err != nil {
		return err
	}
	c.PayloadSHA256 = fmt.Sprintf("%x", hash.Sum(nil))
	runnerArgs := []string{"--wait"}
	if strings.HasSuffix(c.Compression, "-random") || c.Compression == "unload-secured" {
		runnerArgs = append(runnerArgs, "--rwx")
	}
	if isUnloadProfile(c.Compression) {
		runnerArgs = append(runnerArgs, "--async-unload")
	}
	runnerArgs = append(runnerArgs, blob)
	runner, err := startProcess(ctx, env, filepath.Join(logDir, "runner.log"), opts.runner, runnerArgs...)
	if err != nil {
		return fmt.Errorf("execute converted blob: %w", err)
	}
	defer func() { resultErr = errors.Join(resultErr, runner.stop()) }()
	c.PID = runner.cmd.Process.Pid
	sessionCtx, sessionCancel := context.WithTimeout(ctx, opts.sessionTimeout)
	target, err := waitForTarget(sessionCtx, rpc, server, runner, l, generated.ImplantName, opts.arch, c.Mode)
	sessionCancel()
	if err != nil {
		return fmt.Errorf("wait for implant registration: %w", err)
	}
	fmt.Printf("Connected %s %s (%s, windows/%s, pid %d)\n", l.transport, c.Mode, generated.ImplantName, opts.arch, runner.cmd.Process.Pid)
	if err := pingTarget(ctx, rpc, server, runner, target); err != nil {
		return err
	}
	c.PingNonce = pingNonce
	if isUnloadProfile(c.Compression) {
		killCtx, killCancel := context.WithTimeout(ctx, 10*time.Second)
		defer killCancel()
		target.Timeout = int64(5 * time.Second)
		if _, err := rpc.Kill(killCtx, &sliverpb.KillReq{Request: target}); err != nil {
			return fmt.Errorf("stop implant for unload: %w", err)
		}
		unloadCtx, unloadCancel := context.WithTimeout(ctx, 120*time.Second)
		defer unloadCancel()
		if c.Mode == "beacon" {
			if err := signalUnload(unloadCtx, runner.cmd.Process.Pid); err != nil {
				return err
			}
			if err := waitForKillDelivery(unloadCtx, rpc, runner, target.BeaconID); err != nil {
				return err
			}
		} else if err := waitForRunnerReturn(unloadCtx, runner, filepath.Join(logDir, "runner.log")); err != nil {
			return err
		}
		if c.Mode == "session" {
			if err := signalUnload(unloadCtx, runner.cmd.Process.Pid); err != nil {
				return err
			}
		}
		if err := waitForUnload(unloadCtx, runner, filepath.Join(logDir, "runner.log")); err != nil {
			return err
		}
		c.Unloaded = true
	}
	return nil
}

// Four existing profiles cover explicit legacy mode without expanding the
// 68-case full matrix; every other profile retains the CLI's direct default.
func legacySyscallProfile(profile string) bool {
	switch profile {
	case "raw", "decoy", "native", "unload":
		return true
	default:
		return false
	}
}

func syscallMode(profile string) string {
	if legacySyscallProfile(profile) {
		return "legacy"
	}
	return "direct"
}

func conversionArguments(profile, library, blob string) []string {
	args := []string{"--call-export", "StartW", "-o", blob}
	if legacySyscallProfile(profile) {
		args = append(args, "--disable-direct-syscalls")
	}
	if strings.Contains(profile, "aplib") {
		args = append(args, "--compress")
	}
	if strings.HasSuffix(profile, "-random") || profile == "unload-secured" {
		args = append(args, "--seed", "12297829382473034410")
	} else {
		args = append(args, "--disable-randomize")
	}
	if profile != "header" && profile != "decoy" && profile != "native" {
		args = append(args, "--disable-header-overwrite")
	}
	switch profile {
	case "sections", "sections-aplib", "sections-random", "sections-aplib-random", "unload-secured":
	default:
		args = append(args, "--disable-section-encrypt")
	}
	if profile != "scrub" && profile != "native-scrub" {
		args = append(args, "--disable-scrub-metadata")
	}
	switch profile {
	case "decoy":
		args = append(args, "--decoy-path", library)
	case "native", "native-scrub", "native-unload":
		args = append(args, "--native-path", library)
	}
	switch profile {
	case "unload", "unload-release", "native-unload", "unload-secured":
	default:
		args = append(args, "--disable-unload-support", "--disable-keep-image")
	}
	return append(args, library)
}

func isUnloadProfile(profile string) bool {
	return strings.HasPrefix(profile, "unload") || profile == "native-unload"
}

func killTaskDelivered(task *clientpb.BeaconTask, beaconID string) (bool, error) {
	if task == nil || task.BeaconID != beaconID || task.Description != "KillReq" {
		return false, errors.New("kill beacon task correlation mismatch")
	}
	switch task.State {
	case "pending":
		return false, nil
	case "sent":
		if task.SentAt <= 0 {
			return false, errors.New("kill task is sent without a delivery timestamp")
		}
		return true, nil
	case "completed":
		if task.CompletedAt <= 0 {
			return false, errors.New("kill task is completed without a completion timestamp")
		}
		return true, nil
	default:
		return false, fmt.Errorf("unexpected kill task state %q", task.State)
	}
}

func waitForKillDelivery(ctx context.Context, rpc rpcpb.SliverRPCClient, runner *process, beaconID string) error {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		pollCtx, pollCancel := context.WithTimeout(ctx, 5*time.Second)
		tasks, err := rpc.GetBeaconTasks(pollCtx, &clientpb.Beacon{ID: beaconID})
		pollCancel()
		if err != nil {
			return fmt.Errorf("fetch kill task: %w", err)
		}
		found := false
		for _, task := range tasks.GetTasks() {
			if task.GetDescription() != "KillReq" {
				continue
			}
			delivered, err := killTaskDelivered(task, beaconID)
			if err != nil {
				return err
			}
			if delivered {
				return nil
			}
			found = true
		}
		if err := runner.alive(); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for kill delivery (task found=%t): %w", found, ctx.Err())
		case <-ticker.C:
		}
	}
}

func waitForRunnerReturn(ctx context.Context, runner *process, logPath string) error {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		data, err := os.ReadFile(logPath)
		if err != nil {
			return fmt.Errorf("read runner return evidence: %w", err)
		}
		for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
			if line == "CHURRO_RUNNER_RETURNED=0" {
				return nil
			}
		}
		if err := runner.alive(); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for session export return: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

func unloadLogComplete(path string) (bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	counts := map[string]int{}
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		switch line {
		case "CHURRO_RUNNER_RETURNED=0", "CHURRO_UNLOAD_ASYNC=1", "CHURRO_UNLOAD_BEGIN", "CHURRO_UNLOAD_END=0", "CHURRO_UNLOAD_AGAIN=1", "CHURRO_HANDLER_REMOVED", "CHURRO_BUFFER_FREED":
			counts[line]++
		}
	}
	for marker, count := range counts {
		if count != 1 {
			return false, fmt.Errorf("duplicate runner marker %s", marker)
		}
	}
	for _, marker := range []string{"CHURRO_UNLOAD_BEGIN", "CHURRO_UNLOAD_END=0", "CHURRO_UNLOAD_AGAIN=1", "CHURRO_HANDLER_REMOVED", "CHURRO_BUFFER_FREED"} {
		if counts[marker] != 1 {
			return false, nil
		}
	}
	if counts["CHURRO_RUNNER_RETURNED=0"] == 0 && counts["CHURRO_UNLOAD_ASYNC=1"] == 0 {
		return false, nil
	}
	return true, nil
}

func waitForUnload(ctx context.Context, runner *process, logPath string) error {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		complete, err := unloadLogComplete(logPath)
		if err != nil {
			return fmt.Errorf("read unload evidence: %w", err)
		}
		if complete {
			select {
			case <-runner.done:
				if runner.err != nil {
					return fmt.Errorf("runner failed after unload: %w", runner.err)
				}
			default:
			}
			return nil
		}
		if err := runner.alive(); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for explicit unload: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

func validateTarget(osName, driver, native, target string) error {
	if osName != "windows" || (driver != "amd64" && driver != "arm64") || driver != native {
		return fmt.Errorf("driver must execute natively on Windows amd64/arm64: driver=%s/%s native=%s", osName, driver, native)
	}
	if target == driver || (target == "386" && native == "amd64") {
		return nil
	}
	return fmt.Errorf("cannot execute target windows/%s on native %s", target, native)
}

func unusedPort() (int, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port, nil
}

func waitForTCP(ctx context.Context, port int, p *process) error {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := p.alive(); err != nil {
			return err
		}
		conn, err := (&net.Dialer{Timeout: 500 * time.Millisecond}).DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			conn.Close()
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func printLogTail(path string) {
	file, err := os.Open(path)
	if err != nil {
		return
	}
	defer file.Close()
	if info, err := file.Stat(); err == nil && info.Size() > 32*1024 {
		_, _ = file.Seek(-32*1024, io.SeekEnd)
	}
	fmt.Fprintf(os.Stderr, "\n--- %s ---\n", filepath.Base(path))
	_, _ = io.Copy(os.Stderr, file)
}
