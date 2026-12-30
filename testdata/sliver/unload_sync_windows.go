//go:build windows

package main

import (
	"context"
	"fmt"
	"time"

	"golang.org/x/sys/windows"
)

func signalUnload(ctx context.Context, pid int) error {
	name, err := windows.UTF16PtrFromString(fmt.Sprintf(`Local\ChurroUnload-%d`, pid))
	if err != nil {
		return err
	}
	for {
		handle, err := windows.OpenEvent(windows.EVENT_MODIFY_STATE|windows.SYNCHRONIZE, false, name)
		if err == nil {
			defer windows.CloseHandle(handle)
			if err := windows.SetEvent(handle); err != nil {
				return fmt.Errorf("set unload event: %w", err)
			}
			return nil
		}
		if err != windows.ERROR_FILE_NOT_FOUND {
			return fmt.Errorf("open unload event: %w", err)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for unload event: %w", ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
}
