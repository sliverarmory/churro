//go:build windows

package main

import (
	"context"
	"fmt"

	"golang.org/x/sys/windows"
)

func signalUnload(ctx context.Context, pid int) error {
	name, err := windows.UTF16PtrFromString(fmt.Sprintf(`Local\ChurroUnload-%d`, pid))
	if err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	handle, err := windows.CreateEvent(nil, 1, 0, name)
	if err != nil && err != windows.ERROR_ALREADY_EXISTS {
		return fmt.Errorf("create unload event: %w", err)
	}
	defer windows.CloseHandle(handle)
	if err := windows.SetEvent(handle); err != nil {
		return fmt.Errorf("set unload event: %w", err)
	}
	return nil
}
