package vfs

import (
	"errors"
	"hash/fnv"
	"os"
	"syscall"

	"golang.org/x/sys/windows"
)

func setHostAppend(*os.File, bool) error { return nil }

func appendHost(file *os.File, b []byte) (int, error) {
	// A byte offset of -1 appends atomically on a synchronous disk handle.
	at := windows.Overlapped{Offset: ^uint32(0), OffsetHigh: ^uint32(0)}
	var written uint32
	err := windows.WriteFile(windows.Handle(file.Fd()), b, &written, &at)
	return int(written), err
}

func hostInfo(i os.FileInfo, file *os.File) Info {
	typ := uint32(Regular)
	if i.IsDir() {
		typ = Directory
	} else if i.Mode()&os.ModeSymlink != 0 {
		typ = Symlink
	}
	hash := fnv.New64a()
	hash.Write([]byte(i.Name()))
	t := i.ModTime().UnixNano()
	out := Info{Ino: hash.Sum64() | 1<<63, Mode: typ | uint32(i.Mode().Perm()), Nlink: 1, Size: i.Size(), Atime: t, Mtime: t, Ctime: t}
	if file != nil {
		if raw, err := file.SyscallConn(); err == nil {
			raw.Control(func(fd uintptr) {
				var s syscall.ByHandleFileInformation
				if syscall.GetFileInformationByHandle(syscall.Handle(fd), &s) == nil {
					out.Ino = uint64(s.FileIndexHigh)<<32 | uint64(s.FileIndexLow) | 1<<63
					out.Nlink = s.NumberOfLinks
					out.Atime = s.LastAccessTime.Nanoseconds()
					out.Ctime = s.CreationTime.Nanoseconds()
				}
			})
		}
	}
	return out
}

func lockDisk(name string) (*os.File, error) {
	path, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(path, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), name), nil
}

func diskInUse(name string) (bool, error) {
	f, err := os.Open(name)
	if errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return false, f.Close()
}
