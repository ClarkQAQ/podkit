package main

import (
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func init() {
	registerMountSuite(func(c checks, dir string) {
		for _, m := range []struct{ name, options string }{
			{"both", "quota"},
			{"user", "usrquota,usrquota_block_hardlimit=4k,usrquota_inode_hardlimit=2"},
			{"group", "grpquota,grpquota_block_hardlimit=4096,grpquota_inode_hardlimit=2"},
			{"inactive", "usrquota_block_hardlimit=8k"},
			{"soft", "usrquota"},
			{"unaligned", "usrquota,usrquota_block_hardlimit=4097"},
		} {
			c.quotaLimits(dir+"/limits-"+m.name, m.name, m.options)
		}
	})
}

type dqblk = [9]uint64

func (c checks) quotaLimits(path, name, options string) {
	prefix := "quota." + name + "."
	if !c.record(prefix+"mkdir", nil, unix.Mkdir(path, 0700)) ||
		!c.record("sys.mount.edge.quota_"+name, nil, unix.Mount("tmpfs", path, "tmpfs", 0, options)) {
		return
	}
	defer unix.Unmount(path, unix.MNT_DETACH)
	fd, err := unix.Open(path, unix.O_DIRECTORY|unix.O_RDONLY, 0)
	if !c.record(prefix+"open", nil, err) {
		return
	}
	defer unix.Close(fd)
	var kind uintptr
	if name == "group" {
		kind = 1
	}
	control := uintptr(fd)
	var beforeSoft int64
	call := func(key string, op, id uintptr, b dqblk) {
		_, _, e := unix.Syscall6(unix.SYS_QUOTACTL_FD, control, (0x800000+op)<<8|kind, id, uintptr(unsafe.Pointer(&b)), 0, 0)
		if key == "ok.grace_active" {
			// Compare the full seven-day grace relative to this kernel's clock.
			now := time.Now().Unix()
			for _, i := range []int{6, 7} {
				if delta := int64(b[i]) - 604800; delta >= beforeSoft && delta <= now {
					b[i] = 604800
				}
			}
		}
		c.record("sys.quotactl_fd."+key+"_"+name, b, syscallError(e))
	}
	get := func(key string) { call("edge."+key, 7, 0, dqblk{}) }
	if name == "both" {
		for i, key := range []string{"info", "setinfo", "usage", "setquota", "next"} {
			c.invoke("quotactl_fd.error.null_"+key, unix.SYS_QUOTACTL_FD, uintptr(fd), 0x80000500+uintptr(i)<<8)
		}
		call("ok.next_root", 9, 0, dqblk{})
		call("error.next_end", 9, 1, dqblk{})
		call("ok.set_grace", 6, 0, dqblk{60, 120, 3 << 32})
		call("ok.read_grace", 5, 0, dqblk{})
		call("error.unknown_mask", 6, 0, dqblk{0, 0, 8 << 32})
		call("error.sysfile_flag", 6, 0, dqblk{0, 0, 4<<32 | 1<<16})
		call("error.root_squash", 6, 0, dqblk{0, 0, 4<<32 | 1})
		call("error.invalid_command", 255, 0, dqblk{})
		call("error.invalid_id", 8, 0xffffffff, dqblk{1, 8: 1})
		call("ok.other_user", 8, 1357, dqblk{8, 4, 0, 5, 4, 8: 5})
		call("ok.other_limits", 7, 1357, dqblk{})
		call("ok.next_user", 9, 1, dqblk{})
		call("error.space_range", 8, 111, dqblk{1 << 53, 8: 1})
		call("error.inode_range", 8, 111, dqblk{3: 1 << 63, 8: 4})
		call("ok.set_limits", 8, 0, dqblk{4, 3: 2, 8: 5})
	}
	get("initial")
	f, err := unix.Openat(fd, "file", unix.O_RDWR|unix.O_CREAT, 0600)
	if !c.record(prefix+"create", nil, err) {
		return
	}
	defer unix.Close(f)
	if name == "unaligned" {
		control = uintptr(f)
		c.quotaReservation(fd, f, get)
		c.invoke("quotactl_fd.error.invalid_id_null_set", unix.SYS_QUOTACTL_FD, control, 0x80000800, 0xffffffff)
		c.invoke("quotactl_fd.error.invalid_id_null_next", unix.SYS_QUOTACTL_FD, control, 0x80000900, 0xffffffff)
		call("error.invalid_next_id", 9, 0xffffffff, dqblk{})
		call("error.invalid_get_id", 7, 0xffffffff, dqblk{})
		call("edge.all_fields", 8, 0, dqblk{8: 0xffff})
		get("cleared")
		return
	}
	get("opened")
	c.record("sys.mkdirat.edge.quota_"+name, nil, unix.Mkdirat(fd, "sub", 0700))
	write := func(key string, off int64, size int) {
		n, err := unix.Pwrite(f, make([]byte, size), off)
		c.record("sys.pwrite64.edge.quota_"+name+"_"+key, n, err)
	}
	if name == "both" {
		c.record("sys.linkat.ok.quota_alias", nil, unix.Linkat(fd, "file", fd, "alias", 0))
		write("short", 0, 8192)
		get("written")
		write("over", 4096, 1)
		write("overwrite", 0, 1)
		c.record("sys.ftruncate.ok.quota_sparse", nil, unix.Ftruncate(f, 65536))
		get("truncated")
		c.record("sys.fallocate.error.quota", nil, unix.Fallocate(f, 0, 4096, 4096))
		c.record("sys.ftruncate.ok.quota_release", nil, unix.Ftruncate(f, 0))
		write("reuse", 1<<20, 1)
		get("reused")
		call("ok.relax_space", 8, 0, dqblk{8, 8: 1})
		get("relaxed")
		write("extra", 0, 1)
		get("extended")
		call("ok.clear", 8, 0, dqblk{8: 5})
		get("cleared")
		c.record("sys.mkdirat.ok.quota_cleared", nil, unix.Mkdirat(fd, "another", 0700))
		get("after_mkdir")
		kind = 1
		call("ok.set_group", 8, 0, dqblk{8, 8: 1})
		write("group", 8192, 1)
		get("group")
		call("ok.clear_group", 8, 0, dqblk{8: 1})
		kind = 0
		call("ok.set_usage", 8, 0, dqblk{2: 2048, 5: 6, 8: 10})
		get("overridden")
		call("edge.unknown_fields", 8, 0, dqblk{8: 0x8000})
		call("ok.disable", 3, 0, dqblk{})
		call("error.disable_twice", 3, 0, dqblk{})
		get("disabled")
		call("ok.enable", 2, 0, dqblk{})
		call("error.enable_twice", 2, 0, dqblk{})
		get("enabled")
		return
	}
	c.record("sys.fallocate.ok.reserve_"+name, nil, unix.Fallocate(f, unix.FALLOC_FL_KEEP_SIZE, 0, 4096))
	c.record("sys.fallocate.edge.reserve_more_"+name, nil, unix.Fallocate(f, unix.FALLOC_FL_KEEP_SIZE, 4096, 4096))
	get("allocated")
	n, err := unix.Write(f, make([]byte, 8192))
	c.record("sys.write.edge.quota_"+name, n, err)
	get("written")
	c.record("sys.fallocate.ok.punch_"+name, nil, unix.Fallocate(f, unix.FALLOC_FL_PUNCH_HOLE|unix.FALLOC_FL_KEEP_SIZE, 0, 4096))
	get("punched")
	switch name {
	case "user":
		kind = 1
		for op, key := range map[uintptr]string{2: "on", 3: "off", 6: "setinfo", 8: "setquota", 9: "next"} {
			call("error.inactive_"+key, op, 0, dqblk{})
		}
	case "soft":
		beforeSoft = time.Now().Unix()
		call("ok.set_soft", 8, 0, dqblk{1: 2, 4: 2, 8: 5})
		call("ok.grace_active", 7, 0, dqblk{})
		var now unix.Timespec
		if c.record("quota.guest_clock", nil, unix.ClockGettime(unix.CLOCK_REALTIME, &now)) {
			later := now
			later.Sec += 7*24*60*60 + 1
			if c.record("sys.clock_settime.ok.past_grace", nil, unix.ClockSettime(unix.CLOCK_REALTIME, &later)) {
				write("clock_expired", 8192, 1)
				c.record("sys.mkdirat.error.quota_clock_expired", nil, unix.Mkdirat(fd, "clock", 0700))
				c.record("sys.clock_settime.error.below_uptime", nil, unix.ClockSettime(unix.CLOCK_REALTIME, &unix.Timespec{}))
				// Without an RTC the old timestamp is already below CLOCK_MONOTONIC.
				var uptime unix.Timespec
				if c.record("quota.uptime", nil, unix.ClockGettime(unix.CLOCK_MONOTONIC, &uptime)) {
					now.Sec = max(now.Sec, uptime.Sec+2)
					c.record("sys.clock_settime.ok.restore_grace", nil, unix.ClockSettime(unix.CLOCK_REALTIME, &now))
				}
			}
		}
		// One second before the epoch is expired even on a VM without an RTC.
		call("ok.expire", 8, 0, dqblk{6: ^uint64(0), 7: ^uint64(0), 8: 48})
		get("expired")
		write("expired", 8192, 1)
		c.record("sys.mkdirat.error.quota_expired", nil, unix.Mkdirat(fd, "new", 0700))
		call("ok.disable", 3, 0, dqblk{})
		write("disabled", 8192, 1)
		call("ok.enable", 2, 0, dqblk{})
		get("reenabled")
	}
}

// A 4097-byte limit reports five 1 KiB blocks but admits only one full page.
func (c checks) quotaReservation(dir, f int, get func(string)) {
	get("opened")
	for i, key := range []string{"on", "off", "format", "info", "setinfo", "get", "set", "next"} {
		c.invoke("quotactl_fd.error.inactive_null_"+key, unix.SYS_QUOTACTL_FD, uintptr(f), 0x80000201+uintptr(i)<<8)
	}
	c.invoke("quotactl_fd.error.inactive_unknown", unix.SYS_QUOTACTL_FD, uintptr(f), 0x8000ff01)
	const keep = unix.FALLOC_FL_KEEP_SIZE
	const punch = unix.FALLOC_FL_PUNCH_HOLE | keep
	c.record("sys.fallocate.ok.keep_beyond_eof", nil, unix.Fallocate(f, keep, 4096, 4096))
	get("allocated")
	c.record("sys.ftruncate.ok.release_beyond_eof", nil, unix.Ftruncate(f, 0))
	get("truncated")
	c.record("sys.fallocate.ok.punch_after_truncate", nil, unix.Fallocate(f, punch, 4096, 4096))
	get("punched")
	c.record("sys.fallocate.ok.keep_again", nil, unix.Fallocate(f, keep, 4096, 4096))
	fd, err := unix.Openat(dir, "file", unix.O_TRUNC|unix.O_RDWR, 0600)
	c.invalidFD("sys.openat.ok.truncate_zero_length", fd, err)
	get("truncated_open")
	c.record("sys.fallocate.ok.punch_after_open", nil, unix.Fallocate(f, punch, 4096, 4096))
	c.record("sys.fallocate.error.quota_rollback", nil, unix.Fallocate(f, 0, 0, 8192))
	get("rolled_back")
	n, err := unix.Write(f, make([]byte, 8192))
	c.record("sys.write.edge.quota_unaligned", n, err)
	get("written")
	c.record("sys.ftruncate.ok.keep_partial_page", nil, unix.Ftruncate(f, 1024))
	get("shrunk")
	c.record("sys.fallocate.ok.release_partial_page", nil, unix.Fallocate(f, punch, 0, 4096))
	get("released")
}
