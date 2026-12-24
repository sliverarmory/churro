package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type process struct {
	cmd      *exec.Cmd
	done     chan struct{}
	err      error
	tree     processTree
	mu       sync.Mutex
	attached bool
	stopOnce sync.Once
	stopErr  error
}

func startProcess(ctx context.Context, env []string, logPath, path string, args ...string) (*process, error) {
	log, err := os.OpenFile(logPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	tree, err := newProcessTree()
	if err != nil {
		log.Close()
		return nil, err
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env, cmd.Stdout, cmd.Stderr = env, log, log
	p := &process{cmd: cmd, done: make(chan struct{}), tree: tree}
	cmd.Cancel = p.kill
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Start(); err != nil {
		log.Close()
		tree.close()
		return nil, err
	}
	p.mu.Lock()
	attachErr := p.tree.attach(cmd)
	p.attached = attachErr == nil
	p.mu.Unlock()
	if attachErr != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = tree.close()
		_ = log.Close()
		return nil, fmt.Errorf("attach process job: %w", attachErr)
	}
	go func() { p.err = cmd.Wait(); _ = log.Close(); close(p.done) }()
	return p, nil
}

func (p *process) kill() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	err := p.tree.kill()
	// The job includes the parent and all its descendants. A second parent
	// Kill can race termination or see an already released Windows handle.
	if p.attached && err == nil {
		return nil
	}
	select {
	case <-p.done:
		return err
	default:
	}
	if p.cmd.Process != nil {
		killErr := p.cmd.Process.Kill()
		if !errors.Is(killErr, os.ErrProcessDone) {
			err = errors.Join(err, killErr)
		}
	}
	return err
}

func (p *process) stop() error {
	p.stopOnce.Do(func() {
		p.stopErr = p.kill()
		<-p.done
		p.mu.Lock()
		defer p.mu.Unlock()
		p.stopErr = errors.Join(p.stopErr, p.tree.close())
	})
	return p.stopErr
}

func (p *process) alive() error {
	select {
	case <-p.done:
		return fmt.Errorf("%s exited unexpectedly: %v", filepath.Base(p.cmd.Path), p.err)
	default:
		return nil
	}
}

func runCommand(ctx context.Context, timeout time.Duration, env []string, logPath, path string, args ...string) (resultErr error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	p, err := startProcess(ctx, env, logPath, path, args...)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, p.stop()) }()
	<-p.done
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return p.err
}

func isolatedEnv(serverRoot, clientRoot, native string) ([]string, error) {
	triple := map[string]string{"amd64": "x86_64-windows-gnu", "arm64": "aarch64-windows-gnu"}[native]
	if triple == "" {
		return nil, fmt.Errorf("unsupported native compiler %q", native)
	}
	zig := `"` + filepath.ToSlash(filepath.Join(serverRoot, "zig", "zig.exe")) + `"`
	goEnv := filepath.Join(filepath.Dir(serverRoot), "go.env")
	// This Sliver revision explicitly sets CC="" for native builds. Go then
	// reads its compiler default from GOENV. Only this isolated server uses it.
	content := "CC=" + zig + " cc -target " + triple + "\nCXX=" + zig + " c++ -target " + triple + "\n"
	if err := os.WriteFile(goEnv, []byte(content), 0o600); err != nil {
		return nil, err
	}
	drop := map[string]bool{"GOENV": true, "GOFLAGS": true, "GOWORK": true, "GOOS": true, "GOARCH": true, "GOROOT": true, "GOPATH": true, "GOTOOLCHAIN": true, "CC": true, "CXX": true, "CGO_ENABLED": true}
	env := make([]string, 0, len(os.Environ())+9)
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		key = strings.ToUpper(key)
		if !drop[key] && !strings.HasPrefix(key, "SLIVER_") {
			env = append(env, entry)
		}
	}
	return append(env, "SLIVER_ROOT_DIR="+serverRoot, "SLIVER_CLIENT_ROOT_DIR="+clientRoot,
		"GOENV="+goEnv, "GOWORK=off", "GOTOOLCHAIN=local",
		"SLIVER_CC_32="+zig+" cc -target x86-windows-gnu",
		"SLIVER_CXX_32="+zig+" c++ -target x86-windows-gnu"), nil
}
