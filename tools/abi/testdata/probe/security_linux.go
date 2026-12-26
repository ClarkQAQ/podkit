package main

import (
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

func syscallError(errno syscall.Errno) error {
	if errno == 0 {
		return nil
	}
	return errno
}

// Query the running kernel's interfaces without installing filters, changing
// the caller's restrictions, or collecting process labels.
func (c checks) security(dir string) {
	for _, test := range []struct {
		name   string
		action uint32
	}{{"allow", unix.SECCOMP_RET_ALLOW}, {"notify", unix.SECCOMP_RET_USER_NOTIF}, {"unknown", 0x12340000}} {
		_, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_GET_ACTION_AVAIL, 0, uintptr(unsafe.Pointer(&test.action)))
		c.record("seccomp.action_"+test.name, nil, syscallError(errno))
	}
	var sizes [3]uint16
	_, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_GET_NOTIF_SIZES, 0, uintptr(unsafe.Pointer(&sizes)))
	c.record("seccomp.notif_sizes", sizes, syscallError(errno))
	_, _, errno = unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_GET_NOTIF_SIZES, 1, 0)
	c.record("seccomp.invalid_flags", nil, syscallError(errno))

	var modules [64]uint64
	size := uint32(unsafe.Sizeof(modules))
	n, _, errno := unix.Syscall(unix.SYS_LSM_LIST_MODULES, uintptr(unsafe.Pointer(&modules)), uintptr(unsafe.Pointer(&size)), 0)
	if c.record("lsm.list", nil, syscallError(errno)) {
		c.record("lsm.length_matches", n <= uintptr(len(modules)) && uintptr(size) == 8*n, nil)
		c.record("context.lsm.modules", modules[:min(n, uintptr(len(modules)))], nil)
	}
	_, _, errno = unix.Syscall6(unix.SYS_LSM_GET_SELF_ATTR, 0, 0, uintptr(unsafe.Pointer(&size)), 0, 0, 0)
	c.record("lsm.invalid_attr", nil, syscallError(errno))
	_, _, errno = unix.Syscall6(unix.SYS_LSM_SET_SELF_ATTR, 0, 0, 0, ^uintptr(0), 0, 0)
	c.record("lsm.invalid_set_flags", nil, syscallError(errno))

	// Only request an empty, unprivileged FID group. Never attach a mark.
	fan, err := unix.FanotifyInit(unix.FAN_REPORT_FID|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK, unix.O_RDONLY)
	if c.record("context.fanotify.fid_group", nil, err) {
		unix.Close(fan)
	}
	c.record("fanotify.bad_fd", nil, unix.FanotifyMark(-1, unix.FAN_MARK_FLUSH, 0, unix.AT_FDCWD, ""))
	c.landlock(dir)

	// Reading the default LDT neither allocates nor modifies any descriptor.
	if runtime.GOARCH == "amd64" {
		var table [128]byte
		n, _, errno := unix.Syscall(154, 2, uintptr(unsafe.Pointer(&table)), uintptr(len(table)))
		c.record("x86.modify_ldt.read_default", n, syscallError(errno))
	}
}

func (c checks) landlock(dir string) {
	for _, test := range []struct {
		name string
		flag uintptr
	}{
		{"abi", unix.LANDLOCK_CREATE_RULESET_VERSION}, {"errata", unix.LANDLOCK_CREATE_RULESET_ERRATA},
	} {
		value, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, test.flag)
		c.record("context.landlock."+test.name, value, syscallError(errno))
	}
	// Invalid fd and flags ensure the probe never restricts its own thread.
	_, _, errno := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, ^uintptr(0), 1<<31, 0)
	c.record("landlock.invalid_restrict_flags", nil, syscallError(errno))
	access := uint64(unix.LANDLOCK_ACCESS_FS_READ_FILE)
	fd, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&access)), 8, 0)
	if !c.record("landlock.create", nil, syscallError(errno)) {
		return
	}
	defer unix.Close(int(fd))
	parent, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if !c.record("landlock.open_path", nil, err) {
		return
	}
	defer unix.Close(parent)
	rule := struct {
		Access uint64
		Parent int32
	}{access, int32(parent)}
	_, _, errno = unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, fd, unix.LANDLOCK_RULE_PATH_BENEATH, uintptr(unsafe.Pointer(&rule)), 0, 0, 0)
	c.record("landlock.add_rule", nil, syscallError(errno))
	rule.Access = 0
	_, _, errno = unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, fd, unix.LANDLOCK_RULE_PATH_BENEATH, uintptr(unsafe.Pointer(&rule)), 0, 0, 0)
	c.record("landlock.empty_rule", nil, syscallError(errno))
}
