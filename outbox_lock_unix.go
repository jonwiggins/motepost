//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package motepost

import (
	"errors"
	"os"
	"syscall"
)

// tryLock takes a kernel lock that ends with the process, however it dies.
// The file stays behind and its presence means nothing.
func tryLock(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrOutboxBusy
		}
		return nil, err
	}
	return f, nil
}
