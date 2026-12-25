//go:build !darwin && !dragonfly && !freebsd && !linux && !netbsd && !openbsd && !windows

package motepost

import (
	"errors"
	"os"
)

// Without a lock two processes could sign one post twice.
func tryLock(string) (*os.File, error) {
	return nil, errors.New("idempotency keys are not supported on this platform")
}
