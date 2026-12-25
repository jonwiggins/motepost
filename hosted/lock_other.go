//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd)

package main

import "errors"

func lockFile(string) (func(), error) {
	return nil, errors.New("rotation needs file locks, run it on Linux, macOS or BSD")
}
