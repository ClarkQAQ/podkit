package main

import (
	"os"
	"slices"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

var mountSuites []func(checks, string)

func registerMountSuite(f func(checks, string)) {
	mountSuites = append(mountSuites, f)
}

func init() {
	registerSuite(func(c checks, dir string) {
		fd, err := unix.OpenTree(unix.AT_FDCWD, dir, unix.O_CLOEXEC)
		c.invalidFD("sys.open_tree.ok.directory", fd, err)
		fd, err = unix.OpenTree(unix.AT_FDCWD, dir, unix.AT_RECURSIVE)
		c.invalidFD("sys.open_tree.edge.recursive_without_clone", fd, err)
		c.record("sys.move_mount.edge.empty", nil, unix.MoveMount(-1, "", unix.AT_FDCWD, dir, unix.MOVE_MOUNT_F_EMPTY_PATH))
		fd, err = unix.Fsopen("podkit-unknown", 0)
		c.invalidFD("sys.fsopen.edge.unknown", fd, err)
		c.record("sys.fsconfig.edge.negative_fd", nil, unix.FsconfigCreate(-1))
		fd, err = unix.Fsmount(-1, 0, 0)
		c.invalidFD("sys.fsmount.edge.bad_fd", fd, err)
		fd, err = unix.Fspick(unix.AT_FDCWD, dir, unix.FSPICK_CLOEXEC)
		c.invalidFD("sys.fspick.edge.directory", fd, err)
		c.record("sys.mount_setattr.edge.empty", nil, unix.MountSetattr(unix.AT_FDCWD, dir, 0, &unix.MountAttr{}))
		d, err := unix.Open(dir, unix.O_DIRECTORY|unix.O_RDONLY, 0)
		if c.record("mounts.quota.directory", nil, err) {
			defer unix.Close(d)
			c.invoke("quotactl_fd.edge.type", unix.SYS_QUOTACTL_FD, uintptr(d), 0x800001ff)
			for _, op := range []struct {
				name string
				cmd  uintptr
			}{{"sync", 0x80000100}, {"getfmt", 0x80000400}, {"getinfo", 0x80000501}, {"enable", 0x80000200}} {
				c.invoke("quotactl_fd.edge."+op.name, unix.SYS_QUOTACTL_FD, uintptr(d), op.cmd)
			}
		}
	})
}

// A command-line argument alone must never activate clock, accounting or
// mount changes when the standalone ELF runs on a host.
func isolatedMountProfile(caps uint64) bool {
	if caps == 0 || os.Args[0] != "/probe" {
		return false
	}
	mask := strconv.FormatUint(caps, 10)
	switch unix.Getppid() {
	case 0: // Fresh PodKit kernel and a marker in its in-memory root.
		data, err := os.ReadFile("/.podkit-abi-mounts")
		return err == nil && string(data) == mask
	case 1: // /init started a detached child in a new QEMU mount namespace.
		sid, err := unix.Getsid(0)
		if err != nil || sid != unix.Getpid() {
			return false
		}
		args, err := os.ReadFile("/proc/cmdline")
		return err == nil && slices.Contains(strings.Fields(string(args)), "PODKIT_ABI_MOUNT_CAPS="+mask)
	}
	return false
}

// This process has a disposable filesystem and no controlling terminal.
func (c checks) mountProfile() {
	var caps [2]unix.CapUserData
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	err := unix.Capget(&hdr, &caps[0])
	effective := uint64(caps[1].Effective)<<32 | uint64(caps[0].Effective)
	if !c.record("context.mounts.effective", effective, err) || !isolatedMountProfile(effective) {
		panic("mount-profile requires an isolated ABI runner")
	}
	dir, err := os.MkdirTemp("", "podkit-mounts-*")
	if !c.record("mounts.private_dir", nil, err) {
		return
	}
	c.invoke("vhangup.ok.detached", unix.SYS_VHANGUP)
	caps[0].Effective &^= 1 << unix.CAP_SYS_TTY_CONFIG
	if c.record("mounts.drop_tty_cap", nil, unix.Capset(&hdr, &caps[0])) {
		c.invoke("vhangup.edge.permitted_only", unix.SYS_VHANGUP)
		caps[0].Effective |= 1 << unix.CAP_SYS_TTY_CONFIG
		c.record("mounts.restore_tty_cap", nil, unix.Capset(&hdr, &caps[0]))
	}
	if !c.record("sys.mount.ok.tmpfs", nil, unix.Mount("tmpfs", dir, "tmpfs", 0, "mode=0700")) {
		return
	}
	for _, name := range []string{"new", "copy", "old", "jail"} {
		if !c.record("mounts.mkdir."+name, nil, unix.Mkdir(dir+"/"+name, 0700)) {
			return
		}
	}
	for _, suite := range mountSuites {
		suite(c, dir)
	}
	c.mountContexts(dir)
	c.mountQuota(dir)
	if c.record("sys.pivot_root.ok.tmpfs", nil, unix.PivotRoot(dir, dir+"/old")) {
		c.record("mounts.chdir_root", nil, unix.Chdir("/"))
		c.record("mounts.old_root_visible", nil, unix.Access("/old/probe", unix.F_OK))
		c.record("sys.umount2.ok.detach_old", nil, unix.Unmount("/old", unix.MNT_DETACH))
		c.record("mounts.old_root_detached", nil, unix.Access("/old/probe", unix.F_OK))
		dir = ""
	}
	if c.record("sys.chroot.ok.directory", nil, unix.Chroot(dir+"/jail")) {
		c.record("mounts.jail_chdir", nil, unix.Chdir("/"))
		c.record("mounts.jail_hides_sibling", nil, unix.Access("/copy", unix.F_OK))
	}
	c.profileClock()
}

func (c checks) mountContexts(dir string) {
	fs, err := unix.Fsopen("tmpfs", unix.FSOPEN_CLOEXEC)
	if !c.record("sys.fsopen.ok.tmpfs", nil, err) {
		return
	}
	defer unix.Close(fs)
	c.invoke("fsconfig.error.null_string", unix.SYS_FSCONFIG, uintptr(fs), unix.FSCONFIG_SET_STRING)
	c.invoke("fsconfig.error.aux", unix.SYS_FSCONFIG, uintptr(fs), unix.FSCONFIG_CMD_CREATE, 0, 0, 1)
	c.record("sys.fsconfig.error.no_superblock", nil, unix.FsconfigReconfigure(fs))
	c.record("sys.fsconfig.ok.mode", nil, unix.FsconfigSetString(fs, "mode", "0700"))
	before, err := unix.Fsmount(fs, 0, 0)
	c.invalidFD("sys.fsmount.error.before_create", before, err)
	if !c.record("sys.fsconfig.ok.create", nil, unix.FsconfigCreate(fs)) {
		return
	}
	c.record("sys.fsconfig.edge.repeat_create", nil, unix.FsconfigCreate(fs))
	c.record("sys.fsconfig.edge.change_after_create", nil, unix.FsconfigSetString(fs, "mode", "0755"))
	tree, err := unix.Fsmount(fs, unix.FSMOUNT_CLOEXEC, 0)
	if !c.record("sys.fsmount.ok.tmpfs", nil, err) {
		return
	}
	defer unix.Close(tree)
	repeat, err := unix.Fsmount(fs, 0, 0)
	c.invalidFD("sys.fsmount.edge.repeat", repeat, err)
	path := dir + "/new"
	if !c.record("sys.move_mount.ok.attach", nil, unix.MoveMount(tree, "", unix.AT_FDCWD, path, unix.MOVE_MOUNT_F_EMPTY_PATH)) {
		return
	}
	pick, err := unix.Fspick(unix.AT_FDCWD, path, unix.FSPICK_CLOEXEC)
	c.invalidFD("sys.fspick.ok.attached", pick, err)
	var st unix.Stat_t
	err = unix.Stat(path, &st)
	c.record("mounts.options", st.Mode&0777, err)
	d, err := unix.Open(path, unix.O_DIRECTORY, 0)
	if c.record("mounts.open_attached", nil, err) {
		c.invoke("quotactl_fd.edge.tmpfs_sync", unix.SYS_QUOTACTL_FD, uintptr(d), 0x80000100)
		unix.Close(d)
	}
	fd, err := unix.OpenTree(unix.AT_FDCWD, path, unix.OPEN_TREE_CLONE|unix.O_CLOEXEC)
	if c.record("sys.open_tree.ok.clone", nil, err) {
		defer unix.Close(fd)
		copyPath := dir + "/copy"
		if c.record("sys.move_mount.ok.clone", nil, unix.MoveMount(fd, "", unix.AT_FDCWD, copyPath, unix.MOVE_MOUNT_F_EMPTY_PATH)) {
			c.record("sys.mount_setattr.ok.readonly", nil, unix.MountSetattr(unix.AT_FDCWD, copyPath, 0, &unix.MountAttr{Attr_set: unix.MOUNT_ATTR_RDONLY}))
			c.record("mounts.clone_readonly", nil, unix.Mkdir(copyPath+"/blocked", 0700))
			c.record("mounts.original_writable", nil, unix.Mkdir(path+"/writable", 0700))
			c.record("mounts.clone_visible", nil, unix.Access(copyPath+"/writable", unix.F_OK))
			c.record("sys.umount2.ok.detach_clone", nil, unix.Unmount(copyPath, unix.MNT_DETACH))
		}
	}
	c.record("sys.umount2.ok.detach_tmpfs", nil, unix.Unmount(path, unix.MNT_DETACH))
}

func (c checks) mountQuota(dir string) {
	path := dir + "/quota"
	if !c.record("mounts.mkdir.quota", nil, unix.Mkdir(path, 0700)) {
		return
	}
	if !c.record("sys.mount.edge.usrquota", nil, unix.Mount("tmpfs", path, "tmpfs", 0, "usrquota")) {
		return
	}
	defer unix.Unmount(path, unix.MNT_DETACH)
	d, err := unix.Open(path, unix.O_DIRECTORY, 0)
	if c.record("mounts.quota.open", nil, err) {
		defer unix.Close(d)
		c.invoke("quotactl_fd.ok.quota_sync", unix.SYS_QUOTACTL_FD, uintptr(d), 0x80000100)
		c.invoke("quotactl_fd.error.null_format", unix.SYS_QUOTACTL_FD, uintptr(d), 0x80000400)
		c.invoke("quotactl_fd.error.group_disabled", unix.SYS_QUOTACTL_FD, uintptr(d), 0x80000401)
		c.invoke("quotactl_fd.edge.project", unix.SYS_QUOTACTL_FD, uintptr(d), 0x80000102)
		var format uint32
		c.invoke("quotactl_fd.ok.format", unix.SYS_QUOTACTL_FD, uintptr(d), 0x80000400, 0, uintptr(unsafe.Pointer(&format)))
		c.record("mounts.quota.format", format, nil)
		var info [3]uint64
		c.invoke("quotactl_fd.ok.info", unix.SYS_QUOTACTL_FD, uintptr(d), 0x80000500, 0, uintptr(unsafe.Pointer(&info)))
		c.record("mounts.quota.info", info, nil)
		usage := func(phase string) {
			var usage [9]uint64
			c.invoke("quotactl_fd.ok."+phase, unix.SYS_QUOTACTL_FD, uintptr(d), 0x80000700, 0, uintptr(unsafe.Pointer(&usage)))
			c.record("mounts.quota."+phase, usage, nil)
		}
		usage("before")
		c.record("mounts.quota.write", nil, os.WriteFile(path+"/data", []byte("x"), 0600))
		c.record("mounts.quota.link", nil, unix.Linkat(d, "data", d, "hard", 0))
		usage("after")
		pinned, err := unix.Openat(d, "data", unix.O_RDWR, 0)
		if !c.record("mounts.quota.pin", nil, err) {
			return
		}
		c.record("mounts.quota.unlink_alias", nil, unix.Unlinkat(d, "hard", 0))
		c.record("mounts.quota.unlink", nil, unix.Unlinkat(d, "data", 0))
		n, err := unix.Pwrite(pinned, []byte("x"), 1<<20)
		c.record("mounts.quota.sparse", n, err)
		c.invoke("sync.edge.unlinked_dirty_file", unix.SYS_SYNC)
		usage("unlinked")
		c.record("mounts.quota.unpin", nil, unix.Close(pinned))
		usage("released")
	}
}
