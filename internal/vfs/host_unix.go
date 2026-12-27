//go:build darwin || linux

package vfs

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func setHostAppend(file *os.File, on bool) error {
	flags, err := unix.FcntlInt(file.Fd(), unix.F_GETFL, 0)
	if err != nil {
		return err
	}
	flags &^= unix.O_APPEND
	if on {
		flags |= unix.O_APPEND
	}
	_, err = unix.FcntlInt(file.Fd(), unix.F_SETFL, flags)
	return err
}

func appendHost(file *os.File, b []byte) (int, error) {
	return file.Write(b)
}

func hostInfo(i os.FileInfo, _ *os.File) Info {
	s := i.Sys().(*syscall.Stat_t)
	atime, ctime := hostTimes(s)
	return Info{Ino: s.Ino | 1<<63, Mode: uint32(s.Mode), UID: s.Uid, GID: s.Gid, Nlink: uint32(s.Nlink), Size: s.Size, Atime: atime, Mtime: i.ModTime().UnixNano(), Ctime: ctime}
}

func lockDisk(name string) (*os.File, error) {
	f, err := os.OpenFile(name, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func diskInUse(name string) (bool, error) {
	f, err := os.Open(name)
	if err != nil {
		return false, err
	}
	defer f.Close()
	err = syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)
	if err == syscall.EWOULDBLOCK {
		return true, nil
	}
	return false, err
}
