package main

import (
	"encoding/binary"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

func init() {
	registerMountSuite(func(c checks, dir string) {
		fd, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY, 0)
		if c.record("mounts.root", nil, err) {
			defer unix.Close(fd)
			c.invoke("fchroot.ok.root", 472, uintptr(fd))
		}
		f, err := unix.Open(dir+"/handle", unix.O_RDWR|unix.O_CREAT|unix.O_EXCL, 0600)
		if !c.record("mounts.handle", nil, err) {
			return
		}
		defer unix.Close(f)
		h, _, err := unix.NameToHandleAt(f, "", unix.AT_EMPTY_PATH)
		if !c.record("sys.name_to_handle_at.ok.empty", nil, err) {
			return
		}
		copyFD, err := unix.OpenByHandleAt(f, h, unix.O_RDONLY)
		if c.record("sys.open_by_handle_at.ok.file", nil, err) {
			defer unix.Close(copyFD)
			var a, b unix.Stat_t
			if unix.Fstat(f, &a) == nil && unix.Fstat(copyFD, &b) == nil {
				c.record("mounts.handle_same_inode", a.Ino == b.Ino, nil)
			}
		}
	})
	registerSuite(func(c checks, _ string) {
		for _, file := range []string{"current", "apparmor/current"} {
			b, err := os.ReadFile("/proc/self/attr/" + file)
			c.record("lsm.proc."+file, string(b), err)
		}
		var buf [128]byte
		for _, tc := range []struct {
			key         string
			id          uint64
			attr, flags uintptr
			length      uint32
		}{
			{"ok.current", 0, 100, 0, 128},
			{"edge.short", 0, 100, 0, 32},
			{"edge.single_label", 104, 100, 1, 128},
			{"edge.no_hook", 110, 100, 1, 128},
			{"edge.exec", 0, 101, 0, 128},
			{"edge.prev", 0, 104, 0, 128},
			{"edge.unknown", 0, 999, 0, 128},
		} {
			clear(buf[:])
			binary.LittleEndian.PutUint64(buf[:], tc.id)
			size := tc.length
			n, _, e := unix.Syscall6(unix.SYS_LSM_GET_SELF_ATTR, tc.attr, uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&size)), tc.flags, 0, 0)
			c.record("sys.lsm_get_self_attr."+tc.key, []any{n, size, buf[:min(size, 128)]}, syscallError(e))
			c.record("lsm.size."+tc.key, size, nil)
		}
		for _, tc := range []struct{ key, request string }{{"ok.query", "permprofile unconfined"}, {"error.syntax", "invalid"}, {"edge.empty", ""}} {
			clear(buf[:])
			binary.LittleEndian.PutUint64(buf[:], 104)
			n := copy(buf[32:], tc.request)
			size := uintptr((32 + n + 7) &^ 7)
			binary.LittleEndian.PutUint64(buf[16:], uint64(size))
			binary.LittleEndian.PutUint64(buf[24:], uint64(n))
			c.invoke("lsm_set_self_attr."+tc.key, unix.SYS_LSM_SET_SELF_ATTR, 100, uintptr(unsafe.Pointer(&buf)), size, 0)
		}
	})
}
