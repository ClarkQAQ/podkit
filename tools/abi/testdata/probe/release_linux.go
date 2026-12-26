package main

import (
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

func (c checks) robustUnlock() {
	const (
		wake   = 1 | 128 | 512
		list32 = 1024
	)
	for _, tc := range []struct {
		name string
		op   uintptr
	}{{"list64", wake}, {"list32", wake | list32}} {
		word, pending := uint32(1), ^uint64(0)
		n, _, errno := unix.Syscall6(unix.SYS_FUTEX, uintptr(unsafe.Pointer(&word)), tc.op, 1, 0, uintptr(unsafe.Pointer(&pending)), 0)
		c.record("thread.robust."+tc.name, n, syscallError(errno))
		c.record("thread.robust."+tc.name+"_word", word, nil)
		c.record("thread.robust."+tc.name+"_pending", pending, nil)
	}
	var word uint32 = 1
	_, _, errno := unix.Syscall6(unix.SYS_FUTEX, uintptr(unsafe.Pointer(&word)), wake, 1, 0, 0, 0)
	c.record("thread.robust.invalid_pending", nil, syscallError(errno))
	c.record("thread.robust.after_fault", word, nil)

	for _, tc := range []struct {
		name  string
		flags uintptr
		node  uint32
	}{{"numa", 4, ^uint32(0)}, {"bad_node", 4, 0xfffffffe}, {"mpol", 8, 0}} {
		pair := uint64(tc.node)<<32 | 1
		n, _, errno := unix.Syscall6(unix.SYS_FUTEX_WAKE, uintptr(unsafe.Pointer(&pair)), 1, 1, tc.flags|130, 0, 0)
		c.record("thread.futex_wake_"+tc.name, n, syscallError(errno))
		c.record("thread.futex_node_"+tc.name, uint32(pair>>32) != ^uint32(0), nil)
	}
}

func (c checks) rename(dir string) {
	const at = unix.AT_FDCWD
	a, b := dir+"/from", dir+"/to"
	if !c.record("rename.source", nil, os.WriteFile(a, []byte("a"), 0600)) ||
		!c.record("rename.target", nil, os.WriteFile(b, []byte("b"), 0600)) {
		return
	}
	c.record("rename.noreplace", nil, unix.Renameat2(at, a, at, b, unix.RENAME_NOREPLACE))
	c.record("rename.invalid", nil, unix.Renameat2(at, a, at, b, unix.RENAME_EXCHANGE|unix.RENAME_WHITEOUT))
	c.record("rename.exchange", nil, unix.Renameat2(at, a, at, b, unix.RENAME_EXCHANGE))
	v, err := os.ReadFile(a)
	c.record("rename.exchanged_data", string(v), err)
	c.record("rename.whiteout", nil, unix.Renameat2(at, a, at, b, unix.RENAME_WHITEOUT))
	var st unix.Stat_t
	err = unix.Lstat(a, &st)
	c.record("rename.old_mode", st.Mode, err)
	v, err = os.ReadFile(b)
	c.record("rename.moved_data", string(v), err)
	c.record("rename.whiteout_create", nil, unix.Mknodat(at, dir+"/whiteout", unix.S_IFCHR, 0))
	c.record("rename.whiteout_link", nil, unix.Link(dir+"/whiteout", dir+"/linked"))
}

// Keep the two rulesets on one disposable OS thread. It exits while
// locked so no other probe inherits no_new_privs or the Landlock layers.
func (c checks) whiteoutRules(dir string) {
	done := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		defer close(done)
		restrict := func(access uint64, name string) bool {
			fd, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&access)), 8, 0)
			if !c.record("landlock."+name+"_create", nil, syscallError(errno)) {
				return false
			}
			defer unix.Close(int(fd))
			const noNewPrivs = 1 << 4
			_, _, errno = unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, noNewPrivs, 0)
			return c.record("landlock."+name+"_restrict", nil, syscallError(errno))
		}
		if !restrict(unix.LANDLOCK_ACCESS_FS_MAKE_CHAR, "char") {
			return
		}
		const at = unix.AT_FDCWD
		node := dir + "/ll-node"
		c.record("landlock.allow_whiteout", nil, unix.Mknodat(at, node, unix.S_IFCHR, 0))
		c.record("landlock.allow_link", nil, unix.Link(node, dir+"/ll-link"))
		if !restrict(unix.LANDLOCK_ACCESS_FS_MAKE_REG, "reg") {
			return
		}
		c.record("landlock.deny_whiteout", nil, unix.Mknodat(at, dir+"/ll-denied", unix.S_IFCHR, 0))
		c.record("landlock.deny_link", nil, unix.Link(node, dir+"/ll-link2"))
		from, to := dir+"/ll-fifo", dir+"/ll-moved"
		if c.record("landlock.fifo", nil, unix.Mkfifo(from, 0600)) {
			c.record("landlock.deny_rename_whiteout", nil, unix.Renameat2(at, from, at, to, unix.RENAME_WHITEOUT))
			c.record("landlock.allow_rename", nil, unix.Rename(from, to))
		}
	}()
	<-done
}
