package main

import (
	"bytes"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

func init() {
	registerSuite(func(c checks, dir string) {
		c.fileCalls(dir)
		c.mountCalls(dir)
	})
}

func (c checks) fileCalls(dir string) {
	d, err := unix.Open(dir, unix.O_DIRECTORY|unix.O_RDONLY, 0)
	if !c.record("files.directory", nil, err) {
		return
	}
	defer unix.Close(d)
	const name = "file-calls"
	fd, err := unix.Openat(d, name, unix.O_CREAT|unix.O_EXCL|unix.O_RDWR, 0600)
	if !c.record("sys.openat.ok.create", nil, err) {
		return
	}
	defer unix.Close(fd)
	c.evidence("openat", "error", "file.open_missing")
	c.evidence("openat", "edge", "file.exclusive_collision")
	path := dir + "/" + name
	c.fileXattrs(path, fd)
	c.cwdCalls(dir, path, d, fd)
	c.pathCalls(d, name, fd)
	c.metadataCalls(d, name, path, fd)
	c.storageCalls(d, path, fd)
}

func (c checks) fileXattrs(path string, fd int) {
	const key = "user.file"
	for _, x := range []struct {
		prefix string
		set    func(string, []byte, int) error
		get    func(string, []byte) (int, error)
		list   func([]byte) (int, error)
		remove func(string) error
	}{
		{"",
			func(k string, b []byte, f int) error { return unix.Setxattr(path, k, b, f) },
			func(k string, b []byte) (int, error) { return unix.Getxattr(path, k, b) },
			func(b []byte) (int, error) { return unix.Listxattr(path, b) },
			func(k string) error { return unix.Removexattr(path, k) }},
		{"l",
			func(k string, b []byte, f int) error { return unix.Lsetxattr(path, k, b, f) },
			func(k string, b []byte) (int, error) { return unix.Lgetxattr(path, k, b) },
			func(b []byte) (int, error) { return unix.Llistxattr(path, b) },
			func(k string) error { return unix.Lremovexattr(path, k) }},
		{"f",
			func(k string, b []byte, f int) error { return unix.Fsetxattr(fd, k, b, f) },
			func(k string, b []byte) (int, error) { return unix.Fgetxattr(fd, k, b) },
			func(b []byte) (int, error) { return unix.Flistxattr(fd, b) },
			func(k string) error { return unix.Fremovexattr(fd, k) }},
	} {
		op := "sys." + x.prefix
		data := []byte{0, 0xff, 1}
		c.record(op+"setxattr.ok.create", nil, x.set(key, data, unix.XATTR_CREATE))
		c.record(op+"setxattr.error.collision", nil, x.set(key, data, unix.XATTR_CREATE))
		var buf [256]byte
		n, err := x.get(key, buf[:])
		c.record(op+"getxattr.ok.binary", bytes.Equal(buf[:max(0, n)], data), err)
		n, err = x.get(key, buf[:1])
		c.record(op+"getxattr.error.short", n, err)
		n, err = x.get(key, nil)
		c.record(op+"getxattr.edge.measure", n, err)
		n, err = x.list(buf[:])
		c.record(op+"listxattr.ok.contains", bytes.Contains(buf[:max(0, n)], []byte(key+"\x00")), err)
		n, err = x.list(buf[:1])
		c.record(op+"listxattr.error.short", n, err)
		n, err = x.list(nil)
		c.record(op+"listxattr.edge.measure", n, err)
		c.record(op+"setxattr.edge.empty", nil, x.set(key, nil, unix.XATTR_REPLACE))
		c.record(op+"removexattr.ok.empty", nil, x.remove(key))
		c.record(op+"removexattr.error.missing", nil, x.remove(key))
		c.record(op+"removexattr.edge.overlong", nil, x.remove("user."+strings.Repeat("a", 251)))
	}
}

func (c checks) cwdCalls(dir, path string, d, fd int) {
	original, err := unix.Open(".", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if !c.record("files.original_cwd", nil, err) {
		return
	}
	defer unix.Close(original)
	defer unix.Fchdir(original)
	c.record("sys.chdir.error.regular", nil, unix.Chdir(path))
	c.record("sys.chdir.edge.empty", nil, unix.Chdir(""))
	c.record("sys.chdir.ok.directory", nil, unix.Chdir(dir))
	var buf [4096]byte
	n, err := unix.Getcwd(buf[:])
	c.record("sys.getcwd.ok.path", n == len(dir)+1 && unix.ByteSliceToString(buf[:]) == dir, err)
	n, err = unix.Getcwd(buf[:len(dir)])
	c.record("sys.getcwd.error.no_terminator", n, err)
	n, err = unix.Getcwd(buf[:len(dir)+1])
	c.record("sys.getcwd.edge.exact", n == len(dir)+1, err)
	c.record("sys.fchdir.error.regular", nil, unix.Fchdir(fd))
	c.record("sys.fchdir.ok.directory", nil, unix.Fchdir(original))
	p, err := unix.Openat(d, ".", unix.O_PATH|unix.O_DIRECTORY, 0)
	if c.record("files.path_directory", nil, err) {
		defer unix.Close(p)
		c.record("sys.fchdir.edge.path_fd", nil, unix.Fchdir(p))
	}
}

func (c checks) pathCalls(d int, name string, fd int) {
	c.record("sys.mknodat.ok.fifo", nil, unix.Mknodat(d, "named-pipe", unix.S_IFIFO|0600, 0))
	c.record("sys.mknodat.error.directory", nil, unix.Mknodat(d, "bad-node", unix.S_IFDIR, 0))
	c.record("sys.mknodat.edge.default_type", nil, unix.Mknodat(d, "plain-node", 0600, 0))
	c.record("sys.mkdirat.ok.create", nil, unix.Mkdirat(d, "subdir", 0700))
	c.record("sys.mkdirat.error.duplicate", nil, unix.Mkdirat(d, "subdir", 0700))
	c.record("sys.mkdirat.edge.empty", nil, unix.Mkdirat(d, "", 0700))
	c.record("sys.symlinkat.ok.relative", nil, unix.Symlinkat(name, d, "sym"))
	c.record("sys.symlinkat.error.exists", nil, unix.Symlinkat(name, d, "sym"))
	c.record("sys.symlinkat.edge.empty_target", nil, unix.Symlinkat("", d, "empty-sym"))
	var buf [64]byte
	n, err := unix.Readlinkat(d, "sym", buf[:])
	c.record("sys.readlinkat.ok.relative", string(buf[:max(0, n)]), err)
	n, err = unix.Readlinkat(d, name, buf[:])
	c.record("sys.readlinkat.error.regular", n, err)
	n, err = unix.Readlinkat(d, "sym", buf[:1])
	c.record("sys.readlinkat.edge.truncated", string(buf[:max(0, n)]), err)
	c.record("sys.linkat.ok.alias", nil, unix.Linkat(d, name, d, "hard", 0))
	c.record("sys.linkat.error.missing", nil, unix.Linkat(d, "missing", d, "none", 0))
	c.record("sys.linkat.edge.follow", nil, unix.Linkat(d, "sym", d, "follow", unix.AT_SYMLINK_FOLLOW))
	c.record("sys.renameat.ok.move", nil, unix.Renameat(d, "hard", d, "moved"))
	c.record("sys.renameat.error.missing", nil, unix.Renameat(d, "hard", d, "moved"))
	c.record("sys.renameat.edge.same_inode", nil, unix.Renameat(d, "moved", d, name))
	c.record("sys.unlinkat.ok.link", nil, unix.Unlinkat(d, "moved", 0))
	c.record("sys.unlinkat.error.directory", nil, unix.Unlinkat(d, "subdir", 0))
	c.record("sys.unlinkat.edge.removedir", nil, unix.Unlinkat(d, "subdir", unix.AT_REMOVEDIR))
	c.record("sys.faccessat.ok.exists", nil, unix.Faccessat(d, name, unix.F_OK, 0))
	c.record("sys.faccessat.error.missing", nil, unix.Faccessat(d, "absent", unix.F_OK, 0))
	c.record("sys.faccessat.edge.invalid_mode", nil, unix.Faccessat(d, name, 8, 0))
	var st unix.Stat_t
	err = unix.Fstatat(d, "sym", &st, unix.AT_SYMLINK_NOFOLLOW)
	c.record("sys.newfstatat.ok.nofollow", st.Mode&unix.S_IFMT == unix.S_IFLNK, err)
	c.record("sys.newfstatat.error.missing", nil, unix.Fstatat(d, "absent", &st, 0))
	err = unix.Fstatat(fd, "", &st, unix.AT_EMPTY_PATH)
	c.record("sys.newfstatat.edge.empty_path", st.Mode&unix.S_IFMT == unix.S_IFREG, err)
}

func (c checks) metadataCalls(d int, name, path string, fd int) {
	c.record("sys.fchmod.ok.owner", nil, unix.Fchmod(fd, 0600))
	c.record("sys.fchmod.error.bad_fd", nil, unix.Fchmod(-1, 0600))
	c.record("sys.fchmod.edge.no_access", nil, unix.Fchmod(fd, 0))
	c.record("sys.fchmodat.ok.owner", nil, unix.Fchmodat(d, name, 0600, 0))
	c.record("sys.fchmodat.error.missing", nil, unix.Fchmodat(d, "absent", 0600, 0))
	c.record("sys.fchmodat.edge.symlink", nil, unix.Fchmodat(d, "sym", 0640, 0))
	uid, gid := unix.Geteuid(), unix.Getegid()
	c.record("sys.fchown.ok.self", nil, unix.Fchown(fd, uid, gid))
	c.record("sys.fchown.error.bad_fd", nil, unix.Fchown(-1, uid, gid))
	c.record("sys.fchown.edge.unchanged", nil, unix.Fchown(fd, -1, -1))
	c.record("sys.fchownat.error.flags", nil, unix.Fchownat(d, name, uid, gid, 1))
	c.record("sys.fchownat.ok.self", nil, unix.Fchownat(d, name, uid, gid, 0))
	c.record("sys.fchownat.error.missing", nil, unix.Fchownat(d, "absent", uid, gid, 0))
	c.record("sys.fchownat.edge.empty_path", nil, unix.Fchownat(fd, "", -1, -1, unix.AT_EMPTY_PATH))
	ts := []unix.Timespec{{Sec: 12345, Nsec: 6789}, {Sec: 98765, Nsec: 4321}}
	c.record("sys.utimensat.error.flags", nil, unix.UtimesNanoAt(d, name, ts, 1))
	c.invoke("utimensat.error.bad_time", unix.SYS_UTIMENSAT, uintptr(fd), 0, 1)
	c.record("sys.utimensat.ok.explicit", nil, unix.UtimesNanoAt(d, name, ts, 0))
	ts[0].Nsec = 1000000000
	c.record("sys.utimensat.error.nanoseconds", nil, unix.UtimesNanoAt(d, name, ts, 0))
	ts[0].Nsec, ts[1].Nsec = unix.UTIME_OMIT, unix.UTIME_OMIT
	c.record("sys.utimensat.edge.omit_missing", nil, unix.UtimesNanoAt(d, "absent", ts, 0))
	var st unix.Stat_t
	err := unix.Fstat(fd, &st)
	c.record("sys.fstat.ok.metadata", []int64{int64(st.Mode & 0777), st.Atim.Sec, st.Atim.Nsec, st.Mtim.Sec, st.Mtim.Nsec}, err)
	c.record("sys.fstat.error.bad_fd", nil, unix.Fstat(-1, &st))
	c.invoke("fstat.edge.null", unix.SYS_FSTAT, uintptr(fd))
	var fs unix.Statfs_t
	err = unix.Statfs(path, &fs)
	c.record("sys.statfs.ok.file", fs.Bsize > 0 && fs.Namelen > 0, err)
	c.record("sys.statfs.error.missing", nil, unix.Statfs(path+".absent", &fs))
	c.record("sys.statfs.edge.empty", nil, unix.Statfs("", &fs))
	err = unix.Fstatfs(fd, &fs)
	c.record("sys.fstatfs.ok.file", fs.Bsize > 0 && fs.Namelen > 0, err)
	c.record("sys.fstatfs.error.bad_fd", nil, unix.Fstatfs(-1, &fs))
	c.invoke("fstatfs.edge.null", unix.SYS_FSTATFS, uintptr(fd))
}

func (c checks) storageCalls(d int, path string, fd int) {
	c.record("sys.truncate.ok.extend", nil, unix.Truncate(path, 12))
	c.record("sys.truncate.error.negative", nil, unix.Truncate(path, -1))
	c.record("sys.truncate.edge.empty", nil, unix.Truncate(path, 0))
	c.record("sys.ftruncate.ok.extend", nil, unix.Ftruncate(fd, 16))
	c.record("sys.ftruncate.error.negative", nil, unix.Ftruncate(fd, -1))
	c.record("sys.ftruncate.edge.empty", nil, unix.Ftruncate(fd, 0))
	c.record("sys.fallocate.ok.allocate", nil, unix.Fallocate(fd, 0, 0, 32))
	c.record("sys.fallocate.error.negative", nil, unix.Fallocate(fd, 0, -1, 1))
	c.record("sys.fallocate.edge.zero", nil, unix.Fallocate(fd, 0, 0, 0))
	c.record("sys.fsync.ok.file", nil, unix.Fsync(fd))
	c.record("sys.fsync.error.bad_fd", nil, unix.Fsync(-1))
	c.record("sys.fsync.edge.directory", nil, unix.Fsync(d))
	c.record("sys.fdatasync.ok.file", nil, unix.Fdatasync(fd))
	c.record("sys.fdatasync.error.bad_fd", nil, unix.Fdatasync(-1))
	c.record("sys.fdatasync.edge.directory", nil, unix.Fdatasync(d))
	c.record("sys.sync_file_range.ok.write", nil, unix.SyncFileRange(fd, 0, 1, unix.SYNC_FILE_RANGE_WRITE))
	c.record("sys.sync_file_range.error.flags", nil, unix.SyncFileRange(fd, 0, 1, 8))
	c.record("sys.sync_file_range.edge.through_eof", nil, unix.SyncFileRange(fd, 0, 0, 0))
	c.invoke("sync.ok.flush", unix.SYS_SYNC)
}

func (c checks) mountCalls(dir string) {
	missing := dir + "/missing"
	c.record("sys.mount.error.missing", nil, unix.Mount("none", missing, "tmpfs", 0, ""))
	c.record("sys.mount.edge.unknown_type", nil, unix.Mount("none", dir, "podkit-unknown", 0, ""))
	c.record("sys.umount2.error.missing", nil, unix.Unmount(missing, 0))
	c.record("sys.umount2.edge.flags", nil, unix.Unmount(dir, 1<<20))
	c.record("sys.pivot_root.error.missing", nil, unix.PivotRoot(missing, dir))
	c.record("sys.pivot_root.edge.empty", nil, unix.PivotRoot("", dir))
	c.record("sys.pivot_root.error.regular", nil, unix.PivotRoot(dir+"/file-calls", dir))
	c.record("sys.pivot_root.error.unknown_old", nil, unix.PivotRoot(dir, missing))
	c.record("sys.chroot.error.missing", nil, unix.Chroot(missing))
	c.record("sys.chroot.edge.current_root", nil, unix.Chroot("/"))
	// Only test vhangup when the probe lacks CAP_SYS_TTY_CONFIG.
	var caps [2]unix.CapUserData
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	if unix.Capget(&hdr, &caps[0]) == nil && caps[0].Effective&(1<<unix.CAP_SYS_TTY_CONFIG) == 0 {
		c.invoke("vhangup.error.unprivileged", unix.SYS_VHANGUP)
	}
	const syncUser = 0x80000100
	c.invoke("quotactl.ok.sync_all", unix.SYS_QUOTACTL, syncUser)
	c.invoke("quotactl.error.type", unix.SYS_QUOTACTL, syncUser|255)
	p, _ := unix.BytePtrFromString(dir)
	c.invoke("quotactl.edge.directory", unix.SYS_QUOTACTL, syncUser, uintptr(unsafe.Pointer(p)))
}
