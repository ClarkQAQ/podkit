//go:build darwin || linux

package filelock

import (
	"os"

	"golang.org/x/sys/unix"
)

func Lock(f *os.File) error { return lock(f, unix.LOCK_EX) }

func TryLease(f *os.File) (bool, error) {
	return tryLease(f, unix.LOCK_EX)
}

func OpenLease(path string) (*os.File, error) { return os.Open(path) }

func TrySharedLease(f *os.File) (bool, error) {
	return tryLease(f, unix.LOCK_SH)
}

func tryLease(f *os.File, mode int) (bool, error) {
	err := lock(f, mode|unix.LOCK_NB)
	if err == unix.EWOULDBLOCK {
		return false, nil
	}
	return err == nil, err
}

func lock(f *os.File, flags int) error {
	for {
		err := unix.Flock(int(f.Fd()), flags)
		if err != unix.EINTR {
			return err
		}
	}
}
