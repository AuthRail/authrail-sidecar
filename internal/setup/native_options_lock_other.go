//go:build !darwin && !linux && !freebsd && !openbsd && !netbsd && !dragonfly

package setup

import (
	"errors"
	"os"
)

func lockNativeOptions(_ *os.Root) (*os.File, error) {
	return nil, errors.New("native installation configuration locking is unavailable on this platform")
}

func lockPrivateFile(_ *os.Root, _ string) (*os.File, error) {
	return nil, errors.New("private installation locking is unavailable on this platform")
}
