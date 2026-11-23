//go:build darwin || linux || freebsd || openbsd || netbsd || dragonfly

package setup

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

func lockNativeOptions(root *os.Root) (*os.File, error) {
	return lockPrivateFile(root, ".native-options.lock")
}

func lockPrivateFile(root *os.Root, name string) (*os.File, error) {
	file, err := root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		if _, readErr := readPrivate(root, name); readErr != nil {
			return nil, errors.New("cannot safely open the private installation lock")
		}
		file, err = root.OpenFile(name, os.O_RDWR, 0600)
	}
	if err != nil {
		return nil, errors.New("cannot open the private installation lock")
	}
	before, err := root.Lstat(name)
	if err != nil {
		file.Close()
		return nil, errors.New("cannot inspect the private installation lock")
	}
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || opened.Mode().Perm()&0077 != 0 || !os.SameFile(before, opened) {
		file.Close()
		return nil, errors.New("the private installation lock changed while opening")
	}
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		file.Close()
		return nil, errors.New("installation is in use; stop its foreground process or wait for the current installation command")
	}
	return file, nil
}
