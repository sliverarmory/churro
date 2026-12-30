//go:build !windows

package main

import (
	"context"
	"errors"
)

func signalUnload(ctx context.Context, pid int) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
		return errors.New("unload events require Windows")
	}
}
