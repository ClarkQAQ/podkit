package main

import (
	"runtime"

	"golang.org/x/sys/unix"
)

var suites []func(checks, string)

func registerSuite(f func(checks, string)) { suites = append(suites, f) }

func (c checks) evidence(name, kind, key string) {
	if r, ok := c[key]; ok {
		c["sys."+name+"."+kind+".via."+key] = r
	}
}

//go:uintptrescapes
func (c checks) invoke(key string, nr uintptr, args ...uintptr) (uintptr, unix.Errno) {
	var a [6]uintptr
	copy(a[:], args)
	n, _, errno := unix.Syscall6(nr, a[0], a[1], a[2], a[3], a[4], a[5])
	c.record("sys."+key, n, syscallError(errno))
	return n, errno
}

//go:uintptrescapes
func (c checks) acquire(key string, nr uintptr, args ...uintptr) int {
	var a [6]uintptr
	copy(a[:], args)
	fd, _, errno := unix.Syscall6(nr, a[0], a[1], a[2], a[3], a[4], a[5])
	c.record("sys."+key, nil, syscallError(errno))
	return int(fd)
}

func (c checks) reserved(name string, nr uintptr) {
	c.invoke(name+".error.zero", nr)
	bad := ^uintptr(0)
	c.invoke(name+".edge.ones", nr, bad, bad, bad, bad, bad, bad)
}

func init() {
	registerSuite(func(c checks, dir string) {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		c.reserved("lookup_dcookie", unix.SYS_LOOKUP_DCOOKIE)
		c.reserved("nfsservctl", unix.SYS_NFSSERVCTL)
		c.existingCalls()
	})
}

func (c checks) existingCalls() {
	for _, tc := range []struct{ name, normal, failure, boundary string }{
		{"munmap", "memory.munmap", "mapping.munmap_unaligned", "mapping.munmap_zero"},
		{"mremap", "mapping.move_fixed", "mapping.move_flags", "mapping.move_zero_new"},
		{"mmap", "memory.mmap", "mapping.mmap_no_type", "mapping.mmap_zero"},
		{"mprotect", "memory.mprotect_read", "mapping.protect_unaligned", "mapping.protect_zero"},
		{"madvise", "memory.madvise", "mapping.advise_unaligned", "mapping.advise_zero"},
		{"mbind", "mapping.mbind_bind", "", "mapping.mbind_preferred_many"},
		{"fanotify_init", "fanotify.fid.init", "", "fanotify.target.init"},
		{"fanotify_mark", "fanotify.fid.mark", "fanotify.fid.permission_event", "fanotify.fid.flush"},
		{"name_to_handle_at", "fanotify.fid.file_handle", "", "fanotify.fid.dir_handle"},
		{"process_vm_readv", "secret.process_vm_read_local", "secret.process_vm_read_remote", ""},
		{"process_vm_writev", "secret.process_vm_write_local", "secret.process_vm_write_remote", ""},
		{"renameat2", "rename.exchange", "rename.invalid", "rename.noreplace"},
		{"seccomp", "seccomp.notif_sizes", "seccomp.invalid_flags", "seccomp.action_unknown"},
		{"memfd_create", "memory.memfd_create", "mapping.memfd_bad_flags", "mapping.memfd_conflict"},
		{"bpf", "bpf.hash.create", "", "bpf.oversize_attr"},
		{"userfaultfd", "uffd.create", "", ""},
		{"statx", "file.statx", "", ""},
		{"rseq", "rseq.v2", "rseq.legacy_busy", "rseq.short"},
		{"pidfd_send_signal", "signal.pidfd_probe", "pidfd.mixed_targets", "pidfd.thread_probe"},
		{"open_tree", "", "mount.open_tree_flags", ""},
		{"move_mount", "", "mount.move_flags", ""},
		{"fsopen", "", "mount.fsopen_flags", ""},
		{"fsconfig", "", "mount.fsconfig_bad_fd", ""},
		{"fsmount", "", "mount.fsmount_flags", ""},
		{"fspick", "", "mount.fspick_flags", ""},
		{"pidfd_open", "process.open_self", "pidfd.zero_pid", "pidfd.nonblock"},
		{"clone3", "", "clone.null", "clone.short"},
		{"close_range", "file.close_range_cloexec", "", ""},
		{"openat2", "", "file.openat2_beneath", ""},
		{"pidfd_getfd", "pidfd.getfd_self", "pidfd.getfd_flags", ""},
		{"faccessat2", "file.faccessat2_empty", "file.faccessat2_invalid_flags", ""},
		{"process_madvise", "", "process.madvise_bad_fd", "process.madvise_empty"},
		{"epoll_pwait2", "", "epoll.bad_mask_size", ""},
		{"mount_setattr", "", "mount.setattr_flags", ""},
		{"quotactl_fd", "", "mount.quota_bad_fd", ""},
		{"landlock_create_ruleset", "landlock.create", "", ""},
		{"landlock_add_rule", "landlock.add_rule", "landlock.empty_rule", ""},
		{"landlock_restrict_self", "landlock.reg_restrict", "landlock.invalid_restrict_flags", ""},
		{"memfd_secret", "secret.create", "secret.invalid_flags", ""},
		{"process_mrelease", "", "process.mrelease_bad_fd", "process.mrelease_self"},
		{"futex_waitv", "", "thread.futex_waitv_reserved", "thread.futex_waitv_mismatch"},
		{"set_mempolicy_home_node", "mapping.home_bind", "mapping.home_bad_flags", "mapping.home_zero"},
		{"cachestat", "file.cachestat", "", ""},
		{"fchmodat2", "file.fchmodat2_empty", "file.fchmodat2_invalid_flags", ""},
		{"map_shadow_stack", "", "context.shadow_stack.invalid_flags", ""},
		{"futex_wake", "thread.futex_wake_empty", "thread.futex_wake_zero_mask", "thread.futex_wake_numa"},
		{"futex_wait", "", "thread.futex_wait_invalid_timeout", "thread.futex_wait_mismatch"},
		{"futex_requeue", "thread.futex_requeue_empty", "thread.futex_requeue_mismatch", ""},
		{"statmount", "mount.statmount_by_fd", "", ""},
		{"listmount", "mount.listmount_first", "", "mount.listmount_overflow"},
		{"lsm_get_self_attr", "", "lsm.invalid_attr", ""},
		{"lsm_set_self_attr", "", "lsm.invalid_set_flags", ""},
		{"lsm_list_modules", "lsm.list", "", ""},
		{"mseal", "mapping.seal_first", "mapping.seal_unaligned", "mapping.seal_zero"},
		{"setxattrat", "xattr.create", "xattr.duplicate", "xattr.short_args"},
		{"getxattrat", "xattr.read", "xattr.short_buffer", "xattr.size"},
		{"listxattrat", "xattr.list_contains_key", "", ""},
		{"removexattrat", "xattr.remove", "", ""},
		{"open_tree_attr", "mount.open_tree_attr", "", ""},
		{"file_getattr", "file.getattr", "file.file_getattr_bad_fd", "file.file_getattr_short"},
		{"file_setattr", "file.setattr_unchanged", "file.file_setattr_bad_fd", "file.file_setattr_short"},
		{"listns", "namespace.listns_first", "namespace.listns_invalid_type", "namespace.listns_overflow"},
		{"rseq_slice_yield", "", "thread.rseq_slice_yield", ""},
		{"fchroot", "file.fchroot_root", "file.fchroot_regular", "file.fchroot_invalid_flags"},
	} {
		c.evidence(tc.name, "ok", tc.normal)
		c.evidence(tc.name, "error", tc.failure)
		c.evidence(tc.name, "edge", tc.boundary)
	}
}
