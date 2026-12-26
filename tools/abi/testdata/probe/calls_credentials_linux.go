package main

import (
	"os"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

func init() {
	registerMountSuite(func(c checks, _ string) { c.taskProfile() })
	registerSuite(func(c checks, _ string) {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		c.taskResources()
		c.taskControl()
		c.taskCredentials()
	})
}

func (c checks) taskCredentials() {
	var hdr unix.CapUserHeader
	err := unix.Capget(&hdr, nil)
	c.record("sys.capget.edge.negotiate", hdr.Version, err)
	c.record("sys.capget.error.null", nil, unix.Capget(nil, nil))
	var caps [2]unix.CapUserData
	hdr.Version = unix.LINUX_CAPABILITY_VERSION_3
	if !c.record("sys.capget.ok.v3", nil, unix.Capget(&hdr, &caps[0])) {
		return
	}
	if caps[0].Effective&(1<<unix.CAP_SYS_ADMIN) == 0 {
		c.record("sys.unshare.error.uts", nil, unix.Unshare(unix.CLONE_NEWUTS))
		fd, err := unix.Open("/proc/self/ns/uts", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err == nil {
			c.record("sys.setns.error.uts", nil, unix.Setns(fd, unix.CLONE_NEWUTS))
			unix.Close(fd)
		}
	}
	if caps[0].Effective&(1<<unix.CAP_SYS_RESOURCE) == 0 {
		limit := unix.Rlimit{Max: 1}
		c.record("sys.prlimit64.edge.raise_nice_limit", nil, unix.Prlimit(0, unix.RLIMIT_NICE, &limit, nil))
	}
	c.record("sys.capset.ok.same", nil, unix.Capset(&hdr, &caps[0]))
	c.record("sys.capset.error.null", nil, unix.Capset(&hdr, nil))
	var bad unix.CapUserHeader
	err = unix.Capset(&bad, &caps[0])
	c.record("sys.capset.edge.version", nil, err)
	c.record("capset.version", bad.Version, nil)
	const omit = ^uintptr(0)
	for _, tc := range []struct {
		suffix                                            string
		id, set, setre, setres, getres, setfs, capability uintptr
	}{
		{"uid", uintptr(unix.Getuid()), unix.SYS_SETUID, unix.SYS_SETREUID, unix.SYS_SETRESUID, unix.SYS_GETRESUID, unix.SYS_SETFSUID, unix.CAP_SETUID},
		{"gid", uintptr(unix.Getgid()), unix.SYS_SETGID, unix.SYS_SETREGID, unix.SYS_SETRESGID, unix.SYS_GETRESGID, unix.SYS_SETFSGID, unix.CAP_SETGID},
	} {
		id, kind := tc.id, tc.suffix
		c.evidence("get"+kind, "ok", "context."+kind)
		c.evidence("gete"+kind, "ok", "context.e"+kind)
		c.evidence("getres"+kind, "ok", "identity.res"+kind+"_consistent")
		var saved uint32
		c.invoke("getres"+kind+".error.null", tc.getres, 0, 0, 0)
		c.invoke("getres"+kind+".edge.alias", tc.getres, uintptr(unsafe.Pointer(&saved)), uintptr(unsafe.Pointer(&saved)), uintptr(unsafe.Pointer(&saved)))
		c.invoke("set"+kind+".ok.same", tc.set, id)
		c.invoke("set"+kind+".error.invalid", tc.set, omit)
		c.invoke("set"+kind+".edge.upper_bits", tc.set, id|(1<<32))
		c.invoke("setre"+kind+".ok.same", tc.setre, id, id)
		c.invoke("setre"+kind+".edge.omit", tc.setre, omit, omit)
		c.invoke("setres"+kind+".ok.same", tc.setres, id, id, id)
		c.invoke("setres"+kind+".edge.omit", tc.setres, omit, omit, omit)
		c.invoke("setfs"+kind+".ok.same", tc.setfs, id)
		before, queryErr := c.invoke("setfs"+kind+".edge.query", tc.setfs, omit)
		if caps[0].Effective&(1<<tc.capability) == 0 && saved == uint32(id) {
			c.invoke("setre"+kind+".error.foreign", tc.setre, id^1, omit)
			c.invoke("setres"+kind+".error.foreign", tc.setres, omit, omit, id^1)
			var real, effective uint32
			_, _, idsErr := unix.Syscall(tc.getres, uintptr(unsafe.Pointer(&real)), uintptr(unsafe.Pointer(&effective)), uintptr(unsafe.Pointer(&saved)))
			foreign := uint32(id) ^ 1
			if idsErr != 0 || queryErr != 0 || foreign == ^uint32(0) || foreign == real || foreign == effective || foreign == saved || foreign == uint32(before) {
				continue
			}
			// Linux returns the previous filesystem ID even for a refused change.
			old, setErr := c.invoke("setfs"+kind+".edge.foreign", tc.setfs, uintptr(foreign))
			after, readErr := c.invoke("setfs"+kind+".edge.after_foreign", tc.setfs, omit)
			c.record("sys.setfs"+kind+".error.foreign_unchanged", setErr == 0 && readErr == 0 && old == before && after == before, nil)
		}
	}
	c.evidence("getgroups", "ok", "context.groups")
	c.invoke("getgroups.error.negative", unix.SYS_GETGROUPS, omit, 0)
	c.invoke("getgroups.edge.count", unix.SYS_GETGROUPS, 0, 0)
	c.invoke("setgroups.error.bad_pointer", unix.SYS_SETGROUPS, 1, 1)
	c.invoke("setgroups.edge.too_many", unix.SYS_SETGROUPS, 65537, 0)
}

func (c checks) taskResources() {
	for name, nr := range map[string]uintptr{"nice": unix.RLIMIT_NICE, "rtprio": unix.RLIMIT_RTPRIO} {
		var v unix.Rlimit
		_, _, errno := unix.Syscall(unix.SYS_GETRLIMIT, nr, uintptr(unsafe.Pointer(&v)), 0)
		c.record("sys.getrlimit.edge."+name, v, syscallError(errno))
	}
	var limit unix.Rlimit
	_, _, errno := unix.Syscall(unix.SYS_GETRLIMIT, unix.RLIMIT_NOFILE, uintptr(unsafe.Pointer(&limit)), 0)
	if c.record("sys.getrlimit.ok.nofile", limit.Cur <= limit.Max, syscallError(errno)) {
		c.invoke("setrlimit.ok.same", unix.SYS_SETRLIMIT, unix.RLIMIT_NOFILE, uintptr(unsafe.Pointer(&limit)))
		var prev unix.Rlimit
		err := unix.Prlimit(0, unix.RLIMIT_NOFILE, nil, &prev)
		c.record("sys.prlimit64.ok.same", prev == limit, err)
	}
	c.invoke("getrlimit.edge.resource_high_bits", unix.SYS_GETRLIMIT, 1<<32|unix.RLIMIT_NOFILE, uintptr(unsafe.Pointer(&limit)))
	c.invoke("getrlimit.error.invalid", unix.SYS_GETRLIMIT, 16, uintptr(unsafe.Pointer(&limit)))
	c.invoke("getrlimit.edge.null", unix.SYS_GETRLIMIT, unix.RLIMIT_NOFILE, 0)
	bad := unix.Rlimit{Cur: 1}
	c.invoke("setrlimit.error.inverted", unix.SYS_SETRLIMIT, unix.RLIMIT_NOFILE, uintptr(unsafe.Pointer(&bad)))
	c.invoke("setrlimit.edge.null", unix.SYS_SETRLIMIT, unix.RLIMIT_NOFILE, 0)
	c.invoke("prlimit64.edge.pid_before_resource", unix.SYS_PRLIMIT64, 1<<30, 16, 0, 0)
	c.invoke("prlimit64.edge.pid_and_bad_input", unix.SYS_PRLIMIT64, 1<<30, unix.RLIMIT_NOFILE, 1, 0)
	c.record("sys.prlimit64.error.missing", nil, unix.Prlimit(1<<30, unix.RLIMIT_NOFILE, nil, &limit))
	c.record("sys.prlimit64.edge.null", nil, unix.Prlimit(0, unix.RLIMIT_NOFILE, nil, nil))
	var usage unix.Rusage
	err := unix.Getrusage(unix.RUSAGE_SELF, &usage)
	c.record("sys.getrusage.ok.self", usage.Utime.Sec >= 0 && uint64(usage.Utime.Usec) < 1e6, err)
	c.record("sys.getrusage.error.null", nil, unix.Getrusage(unix.RUSAGE_SELF, nil))
	c.record("sys.getrusage.error.invalid", nil, unix.Getrusage(2, &usage))
	c.record("sys.getrusage.edge.thread", nil, unix.Getrusage(unix.RUSAGE_THREAD, &usage))
	var times unix.Tms
	start, err := unix.Times(&times)
	c.record("sys.times.ok.cpu", times.Utime >= 0 && times.Stime >= 0, err)
	c.invoke("times.error.bad_pointer", unix.SYS_TIMES, 1)
	end, err := unix.Times(nil)
	c.record("sys.times.edge.null", end >= start, err)
	var info unix.Sysinfo_t
	err = unix.Sysinfo(&info)
	c.record("sys.sysinfo.ok.resources", info.Procs > 0 && info.Unit > 0 && info.Totalram >= info.Freeram, err)
	c.record("sys.sysinfo.error.null", nil, unix.Sysinfo(nil))
	var buf [unsafe.Sizeof(info) + 1]byte
	c.invoke("sysinfo.edge.unaligned", unix.SYS_SYSINFO, uintptr(unsafe.Pointer(&buf[1])))
	var cpu, node uint32
	_, _, errno = unix.Syscall(unix.SYS_GETCPU, uintptr(unsafe.Pointer(&cpu)), uintptr(unsafe.Pointer(&node)), 0)
	var affinity unix.CPUSet
	c.record("sys.getcpu.ok.allowed", unix.SchedGetaffinity(0, &affinity) == nil && affinity.IsSet(int(cpu)), syscallError(errno))
	c.invoke("getcpu.error.bad_cpu", unix.SYS_GETCPU, 1, 0, 0)
	c.invoke("getcpu.edge.null", unix.SYS_GETCPU)
	old := unix.Umask(0077)
	c.record("sys.umask.ok.previous", old&^0777 == 0, nil)
	c.invoke("umask.edge.high_bits", unix.SYS_UMASK, 07777)
	c.invoke("umask.ok.restore", unix.SYS_UMASK, uintptr(old))
}

func (c checks) taskControl() {
	const bad = ^uintptr(0)
	c.evidence("uname", "ok", "kernel.uname")
	c.evidence("uname", "error", "errno.uname_null")
	var buf [unsafe.Sizeof(unix.Utsname{}) + 1]byte
	c.invoke("uname.edge.unaligned", unix.SYS_UNAME, uintptr(unsafe.Pointer(&buf[1])))
	c.evidence("prctl", "ok", "context.no_new_privs")
	c.invoke("prctl.error.invalid", unix.SYS_PRCTL, bad)
	c.invoke("prctl.edge.trailing", unix.SYS_PRCTL, unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 1)
	c.invoke("personality.ok.query", unix.SYS_PERSONALITY, 0xffffffff)
	c.invoke("personality.edge.sign_extended", unix.SYS_PERSONALITY, bad)
	key := "personality.edge.linux32"
	if runtime.GOARCH == "arm64" {
		key = "personality.error.no_aarch32"
	}
	if old, errno := c.invoke(key, unix.SYS_PERSONALITY, 8); errno == 0 {
		var u unix.Utsname
		err := unix.Uname(&u)
		c.record("sys.uname.edge.linux32", unix.ByteSliceToString(u.Machine[:]), err)
		c.invoke("personality.ok.restore", unix.SYS_PERSONALITY, old)
	}
	c.record("sys.unshare.ok.noop", nil, unix.Unshare(0))
	c.record("sys.unshare.error.invalid", nil, unix.Unshare(1))
	c.record("sys.unshare.edge.vm_threads", nil, unix.Unshare(unix.CLONE_VM))
	c.record("sys.setns.error.bad_fd", nil, unix.Setns(-1, 0))
	fd, err := unix.PidfdOpen(unix.Getpid(), 0)
	if err == nil {
		c.record("sys.setns.edge.pidfd_no_flags", nil, unix.Setns(fd, 0))
		unix.Close(fd)
	}
	restrict, err := os.ReadFile("/proc/sys/kernel/dmesg_restrict")
	c.record("context.dmesg_restrict", strings.TrimSpace(string(restrict)), err)
	n, _, errno := unix.Syscall(unix.SYS_SYSLOG, 10, 0, 0)
	if errno != 0 {
		c.record("sys.syslog.error.restricted_size", nil, syscallError(errno))
	} else {
		c.record("sys.syslog.ok.size", n > 0, nil)
	}
	var logbuf byte
	c.invoke("syslog.error.negative_length", unix.SYS_SYSLOG, 3, uintptr(unsafe.Pointer(&logbuf)), bad)
	c.invoke("syslog.edge.zero", unix.SYS_SYSLOG, 3, uintptr(unsafe.Pointer(&logbuf)), 0)

	// Always-invalid arguments, including on a privileged native reference.
	c.invoke("acct.error.bad_pointer", unix.SYS_ACCT, 1)
	var empty byte
	c.invoke("acct.edge.empty", unix.SYS_ACCT, uintptr(unsafe.Pointer(&empty)))
	for name, nr := range map[string]uintptr{"sethostname": unix.SYS_SETHOSTNAME, "setdomainname": unix.SYS_SETDOMAINNAME} {
		c.invoke(name+".error.bad_pointer", nr, 1, 1)
		c.invoke(name+".edge.oversize", nr, 1, 65)
	}
	c.invoke("kexec_load.error.flags", unix.SYS_KEXEC_LOAD, 0, 17, 0, bad)
	c.invoke("kexec_load.edge.null_segment", unix.SYS_KEXEC_LOAD, 0, 1, 0, 0)
	c.invoke("init_module.error.null", unix.SYS_INIT_MODULE, 0, 4096, 0)
	c.invoke("init_module.edge.empty", unix.SYS_INIT_MODULE, 0, 0, 0)
	c.invoke("delete_module.error.null", unix.SYS_DELETE_MODULE, 0, 0)
	c.invoke("delete_module.edge.bad_pointer", unix.SYS_DELETE_MODULE, 1, bad)
	c.invoke("reboot.error.bad_magic", unix.SYS_REBOOT, 0, 0, bad)
	c.invoke("reboot.edge.bad_command", unix.SYS_REBOOT, bad, bad, 0)
}

// Run last in the disposable profile. With no RTC, realtime starts at
// monotonic and a timestamp can be below the kernel floor by the next call.
func (c checks) profileClock() {
	var wall unix.Timespec
	if !c.record("clock.read_before_set", nil, unix.ClockGettime(unix.CLOCK_REALTIME, &wall)) {
		return
	}
	wall.Sec++
	if !c.record("sys.clock_settime.ok.advance", nil, unix.ClockSettime(unix.CLOCK_REALTIME, &wall)) {
		return
	}
	var current unix.Timespec
	err := unix.ClockGettime(unix.CLOCK_REALTIME, &current)
	if c.record("sys.clock_gettime.ok.after_set", current.Nano() >= wall.Nano(), err) {
		c.record("sys.clock_settime.ok.current", nil, unix.ClockSettime(unix.CLOCK_REALTIME, &current))
	}
}

// Run only after mountProfile has verified the disposable kernel.
func (c checks) taskProfile() {
	c.invoke("acct.ok.disable", unix.SYS_ACCT, 0)
	c.invoke("settimeofday.ok.empty", unix.SYS_SETTIMEOFDAY, 0, 0)
	n, _, errno := unix.Syscall(unix.SYS_SYSLOG, 10, 0, 0)
	c.record("sys.syslog.ok.privileged_size", n > 0, syscallError(errno))
	var b byte
	c.invoke("syslog.edge.privileged_empty", unix.SYS_SYSLOG, 3, uintptr(unsafe.Pointer(&b)), 0)
	c.invoke("syslog.error.privileged_negative", unix.SYS_SYSLOG, 3, uintptr(unsafe.Pointer(&b)), ^uintptr(0))
	groups, err := unix.Getgroups()
	if err == nil && len(groups) == 1 {
		gid := uint32(groups[0])
		c.invoke("setgroups.ok.same", unix.SYS_SETGROUPS, 1, uintptr(unsafe.Pointer(&gid)))
		c.invoke("setgroups.error.privileged_count", unix.SYS_SETGROUPS, 65537, 0)
		gid = ^uint32(0)
		c.invoke("setgroups.edge.invalid_id", unix.SYS_SETGROUPS, 1, uintptr(unsafe.Pointer(&gid)))
	}
	for _, tc := range []struct {
		name            string
		nr, fs          uintptr
		ids             func() (int, int, int)
		real, effective func() int
	}{
		{"uid", unix.SYS_SETRESUID, unix.SYS_SETFSUID, unix.Getresuid, unix.Getuid, unix.Geteuid},
		{"gid", unix.SYS_SETRESGID, unix.SYS_SETFSGID, unix.Getresgid, unix.Getgid, unix.Getegid},
	} {
		r, e, s := tc.ids()
		if _, errno := c.invoke("setres"+tc.name+".ok.distinct", tc.nr, uintptr(r)^1, uintptr(e), uintptr(s)^2); errno != 0 {
			continue
		}
		a, b, d := tc.ids()
		c.record("sys.get"+tc.name+".edge.distinct", tc.real() == r^1, nil)
		c.record("sys.gete"+tc.name+".edge.distinct", tc.effective() == e, nil)
		c.record("sys.getres"+tc.name+".ok.distinct", a == r^1 && b == e && d == s^2, nil)
		fs := "setfs" + tc.name
		old, setErr := c.invoke(fs+".ok.switch", tc.fs, uintptr(a))
		changed, readErr := c.invoke(fs+".edge.switched", tc.fs, ^uintptr(0))
		previous, restoreErr := c.invoke(fs+".ok.restore", tc.fs, uintptr(e))
		current, queryErr := c.invoke(fs+".edge.restored", tc.fs, ^uintptr(0))
		valid := setErr == 0 && readErr == 0 && restoreErr == 0 && queryErr == 0
		c.record("credential."+fs+"_verified", valid && old == uintptr(e) && changed == uintptr(a) && previous == changed && current == old && old != changed, nil)
		c.invoke("setres"+tc.name+".ok.restore", tc.nr, uintptr(r), uintptr(e), uintptr(s))
	}
	fd, err := unix.Open("/proc/self/ns/uts", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if !c.record("credential.open_uts", nil, err) {
		return
	}
	defer unix.Close(fd)
	if !c.record("sys.unshare.ok.private_uts", nil, unix.Unshare(unix.CLONE_NEWUTS)) {
		return
	}
	var old unix.Utsname
	if err := unix.Uname(&old); err == nil {
		c.record("sys.sethostname.ok.private", nil, unix.Sethostname([]byte(unix.ByteSliceToString(old.Nodename[:]))))
		c.record("sys.setdomainname.ok.private", nil, unix.Setdomainname([]byte(unix.ByteSliceToString(old.Domainname[:]))))
		for name, nr := range map[string]uintptr{"sethostname": unix.SYS_SETHOSTNAME, "setdomainname": unix.SYS_SETDOMAINNAME} {
			c.invoke(name+".error.privileged_pointer", nr, 1, 1)
			c.invoke(name+".edge.privileged_oversize", nr, 1, 65)
		}
	}
	c.record("sys.setns.ok.restore_uts", nil, unix.Setns(fd, unix.CLONE_NEWUTS))
}
