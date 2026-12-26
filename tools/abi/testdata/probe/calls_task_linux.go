package main

import (
	"os"
	"os/signal"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func init() {
	registerSuite(func(c checks, _ string) {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		c.taskClocks()
		c.taskTimers()
		c.taskScheduling()
		c.taskSignals()
		c.taskThreads()
	})
}

func (c checks) taskClocks() {
	var ts unix.Timespec
	err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	c.record("sys.clock_gettime.ok.monotonic", ts.Sec >= 0 && uint64(ts.Nsec) < 1e9, err)
	c.record("sys.clock_gettime.error.invalid", nil, unix.ClockGettime(42, &ts))
	c.record("sys.clock_gettime.edge.null", nil, unix.ClockGettime(unix.CLOCK_REALTIME, nil))
	err = unix.ClockGetres(unix.CLOCK_REALTIME, &ts)
	c.record("sys.clock_getres.ok.realtime", ts, err)
	c.record("sys.clock_getres.error.invalid", nil, unix.ClockGetres(42, nil))
	c.record("sys.clock_getres.edge.null", nil, unix.ClockGetres(unix.CLOCK_MONOTONIC, nil))

	bad := unix.Timespec{Nsec: 1e9}
	c.record("sys.clock_settime.error.invalid", nil, unix.ClockSettime(42, &bad))
	c.record("sys.clock_settime.edge.nanoseconds", nil, unix.ClockSettime(unix.CLOCK_REALTIME, &bad))
	c.record("sys.nanosleep.ok.zero", nil, unix.Nanosleep(&unix.Timespec{}, nil))
	c.record("sys.nanosleep.error.negative", nil, unix.Nanosleep(&unix.Timespec{Sec: -1}, nil))
	c.record("sys.nanosleep.edge.nanoseconds", nil, unix.Nanosleep(&bad, nil))
	c.record("sys.clock_nanosleep.ok.past", nil, unix.ClockNanosleep(unix.CLOCK_MONOTONIC, unix.TIMER_ABSTIME, &unix.Timespec{}, nil))
	c.record("sys.clock_nanosleep.error.nanoseconds", nil, unix.ClockNanosleep(unix.CLOCK_REALTIME, 0, &bad, nil))
	c.record("sys.clock_nanosleep.edge.raw", nil, unix.ClockNanosleep(unix.CLOCK_MONOTONIC_RAW, 0, &unix.Timespec{}, nil))
	c.record("sys.clock_nanosleep.edge.unsupported_null", nil, unix.ClockNanosleep(unix.CLOCK_MONOTONIC_RAW, 0, nil, nil))

	tv := unix.Timeval{Sec: -1}
	_, _, errno := unix.Syscall(unix.SYS_GETTIMEOFDAY, uintptr(unsafe.Pointer(&tv)), 0, 0)
	c.record("sys.gettimeofday.ok.wall", tv.Sec >= 0 && uint64(tv.Usec) < 1e6, syscallError(errno))
	c.invoke("gettimeofday.error.timezone", unix.SYS_GETTIMEOFDAY, 0, 1)
	c.invoke("gettimeofday.edge.null", unix.SYS_GETTIMEOFDAY)
	tz := [2]int32{-1, -1}
	_, _, errno = unix.Syscall(unix.SYS_GETTIMEOFDAY, 0, uintptr(unsafe.Pointer(&tz)), 0)
	c.record("sys.gettimeofday.edge.timezone", tz, syscallError(errno))
	c.invoke("settimeofday.edge.empty", unix.SYS_SETTIMEOFDAY, 0, 0)
	c.invoke("settimeofday.error.null_page", unix.SYS_SETTIMEOFDAY, 1)
	c.invoke("settimeofday.edge.timezone", unix.SYS_SETTIMEOFDAY, 0, 1)

	tx := unix.Timex{Time: unix.Timeval{Sec: -1}}
	_, err = unix.Adjtimex(&tx)
	c.record("sys.adjtimex.ok.read", tx.Time.Sec >= 0 && tx.Tick > 0, err)
	_, err = unix.Adjtimex(&unix.Timex{Modes: unix.ADJ_TICK, Tick: 1})
	c.record("sys.adjtimex.error.invalid_tick", nil, err)
	_, err = unix.Adjtimex(nil)
	c.record("sys.adjtimex.error.null", nil, err)
	_, err = unix.Adjtimex(&unix.Timex{Modes: 0xa001}) // ADJ_OFFSET_SS_READ
	c.record("sys.adjtimex.edge.offset_read", nil, err)
	tx = unix.Timex{Time: unix.Timeval{Sec: -1}}
	_, err = unix.ClockAdjtime(unix.CLOCK_REALTIME, &tx)
	c.record("sys.clock_adjtime.ok.read", tx.Time.Sec >= 0 && tx.Tick > 0, err)
	_, err = unix.ClockAdjtime(unix.CLOCK_REALTIME, &unix.Timex{Modes: unix.ADJ_TICK, Tick: 1})
	c.record("sys.clock_adjtime.error.invalid_tick", nil, err)
	_, err = unix.ClockAdjtime(42, &unix.Timex{})
	c.record("sys.clock_adjtime.error.invalid", nil, err)
	_, err = unix.ClockAdjtime(unix.CLOCK_MONOTONIC, &unix.Timex{})
	c.record("sys.clock_adjtime.edge.monotonic", nil, err)
}

func (c checks) taskTimers() {
	var it unix.Itimerval
	_, _, errno := unix.Syscall(unix.SYS_GETITIMER, unix.ITIMER_REAL, uintptr(unsafe.Pointer(&it)), 0)
	c.record("sys.getitimer.ok.real", it, syscallError(errno))
	c.invoke("getitimer.error.invalid", unix.SYS_GETITIMER, 3, uintptr(unsafe.Pointer(&it)))
	c.invoke("getitimer.edge.null", unix.SYS_GETITIMER, unix.ITIMER_PROF, 0)
	if it == (unix.Itimerval{}) {
		c.invoke("setitimer.ok.disarm", unix.SYS_SETITIMER, unix.ITIMER_REAL, uintptr(unsafe.Pointer(&it)))
		c.invoke("setitimer.edge.null", unix.SYS_SETITIMER, unix.ITIMER_REAL, 0, uintptr(unsafe.Pointer(&it)))
	}
	it.Value.Usec = 1e6
	c.invoke("setitimer.error.microseconds", unix.SYS_SETITIMER, unix.ITIMER_REAL, uintptr(unsafe.Pointer(&it)))

	event := [16]uint32{3: 1} // SIGEV_NONE
	var id int32
	c.invoke("timer_create.error.invalid", unix.SYS_TIMER_CREATE, 42, 0, uintptr(unsafe.Pointer(&id)))
	c.invoke("timer_create.edge.null", unix.SYS_TIMER_CREATE, unix.CLOCK_MONOTONIC, 0, 0)
	_, _, errno = unix.Syscall(unix.SYS_TIMER_CREATE, unix.CLOCK_MONOTONIC, uintptr(unsafe.Pointer(&event)), uintptr(unsafe.Pointer(&id)))
	if !c.record("sys.timer_create.ok.none", id >= 0, syscallError(errno)) {
		return
	}
	timer := uintptr(id)
	spec := unix.ItimerSpec{Value: unix.Timespec{Sec: 3600}, Interval: unix.Timespec{Sec: 3}}
	var old unix.ItimerSpec
	_, _, errno = unix.Syscall6(unix.SYS_TIMER_SETTIME, timer, 0, uintptr(unsafe.Pointer(&spec)), uintptr(unsafe.Pointer(&old)), 0, 0)
	c.record("sys.timer_settime.ok.arm", old, syscallError(errno))
	_, _, errno = unix.Syscall(unix.SYS_TIMER_GETTIME, timer, uintptr(unsafe.Pointer(&old)), 0)
	c.record("sys.timer_gettime.ok.armed", old.Interval == spec.Interval && old.Value.Sec > 0 && old.Value.Sec <= 3600, syscallError(errno))
	c.invoke("timer_gettime.error.null", unix.SYS_TIMER_GETTIME, timer, 0)
	c.invoke("timer_getoverrun.ok.armed", unix.SYS_TIMER_GETOVERRUN, timer)
	spec = unix.ItimerSpec{Value: unix.Timespec{Nsec: 1e9}}
	c.invoke("timer_settime.error.nanoseconds", unix.SYS_TIMER_SETTIME, timer, 0, uintptr(unsafe.Pointer(&spec)))
	spec = unix.ItimerSpec{Interval: unix.Timespec{Sec: 3}}
	c.invoke("timer_settime.edge.disarm", unix.SYS_TIMER_SETTIME, timer, unix.TIMER_ABSTIME, uintptr(unsafe.Pointer(&spec)))
	_, _, errno = unix.Syscall(unix.SYS_TIMER_GETTIME, timer, uintptr(unsafe.Pointer(&old)), 0)
	c.record("sys.timer_gettime.edge.disarmed", old.Interval == (unix.Timespec{}) && old.Value.Sec > 0 && old.Value.Sec <= 3600, syscallError(errno))
	c.invoke("timer_settime.edge.flags", unix.SYS_TIMER_SETTIME, timer, 2, uintptr(unsafe.Pointer(&spec)))
	c.invoke("timer_settime.edge.null", unix.SYS_TIMER_SETTIME, timer, 0, 0)
	c.invoke("timer_getoverrun.edge.disarmed", unix.SYS_TIMER_GETOVERRUN, timer)
	c.invoke("timer_delete.ok.disarmed", unix.SYS_TIMER_DELETE, timer)
	c.invoke("timer_delete.error.invalid", unix.SYS_TIMER_DELETE, ^uintptr(0))
	c.invoke("timer_delete.edge.deleted", unix.SYS_TIMER_DELETE, timer)
	c.invoke("timer_settime.edge.deleted_bad_pointer", unix.SYS_TIMER_SETTIME, timer, 0, 1)
	c.invoke("timer_getoverrun.error.deleted", unix.SYS_TIMER_GETOVERRUN, timer)
	c.invoke("timer_gettime.edge.deleted", unix.SYS_TIMER_GETTIME, timer, uintptr(unsafe.Pointer(&old)))
}

func (c checks) taskScheduling() {
	const negative = ^uintptr(0)
	tid := uintptr(unix.Gettid())
	c.invoke("sched_yield.ok.self", unix.SYS_SCHED_YIELD)
	c.invoke("sched_getscheduler.ok.self", unix.SYS_SCHED_GETSCHEDULER, 0)
	c.invoke("sched_getscheduler.error.missing", unix.SYS_SCHED_GETSCHEDULER, 1<<30)
	c.invoke("sched_getscheduler.edge.negative", unix.SYS_SCHED_GETSCHEDULER, negative)
	var param int32
	_, _, errno := unix.Syscall(unix.SYS_SCHED_GETPARAM, 0, uintptr(unsafe.Pointer(&param)), 0)
	c.record("sys.sched_getparam.ok.priority", param, syscallError(errno))
	c.invoke("sched_getparam.error.null", unix.SYS_SCHED_GETPARAM, 0, 0)
	c.invoke("sched_getparam.edge.negative", unix.SYS_SCHED_GETPARAM, negative, uintptr(unsafe.Pointer(&param)))
	zero, bad := int32(0), int32(1)
	c.invoke("sched_setparam.ok.self", unix.SYS_SCHED_SETPARAM, 0, uintptr(unsafe.Pointer(&zero)))
	c.invoke("sched_setparam.edge.missing_and_pointer", unix.SYS_SCHED_SETPARAM, 1<<30, 1)
	c.invoke("sched_setparam.error.priority", unix.SYS_SCHED_SETPARAM, tid, uintptr(unsafe.Pointer(&bad)))
	c.invoke("sched_setparam.edge.null", unix.SYS_SCHED_SETPARAM, 0, 0)
	c.invoke("sched_setscheduler.ok.normal", unix.SYS_SCHED_SETSCHEDULER, tid, 0, uintptr(unsafe.Pointer(&zero)))
	c.invoke("sched_setscheduler.edge.missing_and_pointer", unix.SYS_SCHED_SETSCHEDULER, 1<<30, 0, 1)
	c.invoke("sched_setscheduler.error.invalid", unix.SYS_SCHED_SETSCHEDULER, 0, 42, uintptr(unsafe.Pointer(&zero)))
	c.invoke("sched_setscheduler.edge.null", unix.SYS_SCHED_SETSCHEDULER, 0, 0, 0)
	for name, nr := range map[string]uintptr{"sched_get_priority_min": unix.SYS_SCHED_GET_PRIORITY_MIN, "sched_get_priority_max": unix.SYS_SCHED_GET_PRIORITY_MAX} {
		c.invoke(name+".ok.fifo", nr, unix.SCHED_FIFO)
		c.invoke(name+".error.invalid", nr, 42)
		c.invoke(name+".edge.idle", nr, unix.SCHED_IDLE)
	}
	var ts unix.Timespec
	_, _, errno = unix.Syscall(unix.SYS_SCHED_RR_GET_INTERVAL, 0, uintptr(unsafe.Pointer(&ts)), 0)
	c.record("sys.sched_rr_get_interval.ok.self", ts.Sec >= 0 && uint64(ts.Nsec) < 1e9, syscallError(errno))
	c.invoke("sched_rr_get_interval.error.null", unix.SYS_SCHED_RR_GET_INTERVAL, tid, 0)
	c.invoke("sched_rr_get_interval.edge.negative", unix.SYS_SCHED_RR_GET_INTERVAL, negative, uintptr(unsafe.Pointer(&ts)))

	var affinity, empty unix.CPUSet
	c.evidence("sched_getaffinity", "ok", "identity.sched_getaffinity")
	c.invoke("sched_getaffinity.error.null", unix.SYS_SCHED_GETAFFINITY, 0, unsafe.Sizeof(affinity), 0)
	c.invoke("sched_getaffinity.edge.short", unix.SYS_SCHED_GETAFFINITY, 0, 7, uintptr(unsafe.Pointer(&affinity)))
	if unix.SchedGetaffinity(0, &affinity) == nil {
		c.record("sys.sched_setaffinity.ok.same", nil, unix.SchedSetaffinity(0, &affinity))
	}
	c.record("sys.sched_setaffinity.error.empty", nil, unix.SchedSetaffinity(0, &empty))
	c.invoke("sched_setaffinity.edge.zero_length", unix.SYS_SCHED_SETAFFINITY, 0, 0, 0)

	attr, err := unix.SchedGetAttr(0, 0)
	if c.record("sys.sched_getattr.ok.self", nil, err) {
		c.record("sys.sched_getattr.ok.fields", []any{attr.Size, attr.Policy, attr.Nice, attr.Priority}, nil)
		c.record("sys.sched_setattr.ok.self", nil, unix.SchedSetAttr(0, &unix.SchedAttr{Policy: attr.Policy, Nice: attr.Nice}, 0))
	}
	var small unix.SchedAttr
	c.invoke("sched_getattr.edge.negative", unix.SYS_SCHED_GETATTR, negative, uintptr(unsafe.Pointer(&small)), 48)
	c.invoke("sched_getattr.edge.missing_and_short", unix.SYS_SCHED_GETATTR, 1<<30, uintptr(unsafe.Pointer(&small)), 47)
	c.invoke("sched_getattr.error.null", unix.SYS_SCHED_GETATTR, 0, 0, 48)
	c.invoke("sched_getattr.error.short", unix.SYS_SCHED_GETATTR, 0, uintptr(unsafe.Pointer(&small)), 47)
	_, _, errno = unix.Syscall6(unix.SYS_SCHED_GETATTR, 0, uintptr(unsafe.Pointer(&small)), 48, 0, 0, 0)
	c.record("sys.sched_getattr.edge.v0", small.Size, syscallError(errno))
	c.invoke("sched_setattr.error.null", unix.SYS_SCHED_SETATTR, 0, 0)
	c.invoke("sched_setattr.edge.missing_and_pointer", unix.SYS_SCHED_SETATTR, 1<<30, 1)
	c.invoke("sched_setattr.error.flags", unix.SYS_SCHED_SETATTR, 0, uintptr(unsafe.Pointer(&small)), 1)
	small.Size = 47
	c.invoke("sched_setattr.edge.short", unix.SYS_SCHED_SETATTR, 0, uintptr(unsafe.Pointer(&small)))
	c.record("sched.setattr.required_size", small.Size, nil)
	n, err := unix.Getpriority(unix.PRIO_PROCESS, 0)
	if c.record("sys.getpriority.ok.self", n, err) {
		c.record("sys.setpriority.ok.same", nil, unix.Setpriority(unix.PRIO_PROCESS, 0, 20-n))
	}
	c.invoke("getpriority.error.invalid", unix.SYS_GETPRIORITY, 3)
	for which, name := range map[int]string{unix.PRIO_PGRP: "group", unix.PRIO_USER: "user"} {
		v, err := unix.Getpriority(which, 0)
		c.record("sys.getpriority.edge."+name, v >= n && v <= 40, err)
	}
	var caps [2]unix.CapUserData
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	if n > 0 && n < 40 && unix.Capget(&hdr, &caps[0]) == nil && caps[0].Effective&(1<<unix.CAP_SYS_NICE) == 0 {
		err := unix.Setpriority(unix.PRIO_PROCESS, 0, 19-n)
		if err == nil {
			unix.Setpriority(unix.PRIO_PROCESS, 0, 20-n)
		}
		c.record("sys.setpriority.edge.raise", nil, err)
		err = unix.SchedSetAttr(0, &unix.SchedAttr{Nice: int32(19 - n)}, 0)
		if err == nil {
			unix.Setpriority(unix.PRIO_PROCESS, 0, 20-n)
		}
		c.record("sys.sched_setattr.edge.raise", nil, err)
	}
	c.invoke("setpriority.error.invalid", unix.SYS_SETPRIORITY, 3)
	c.invoke("setpriority.edge.missing", unix.SYS_SETPRIORITY, unix.PRIO_PROCESS, 1<<30)
}

func (c checks) taskThreads() {
	var word uint32
	c.invoke("futex.ok.wake", unix.SYS_FUTEX, uintptr(unsafe.Pointer(&word)), 1|128, 1)
	c.invoke("futex.error.unaligned", unix.SYS_FUTEX, uintptr(unsafe.Pointer(&word))+1, 1|128, 1)
	c.evidence("futex", "edge", "thread.futex_mismatch")
	var head, size uintptr
	_, _, errno := unix.Syscall(unix.SYS_GET_ROBUST_LIST, 0, uintptr(unsafe.Pointer(&head)), uintptr(unsafe.Pointer(&size)))
	if c.record("sys.get_robust_list.ok.size", size, syscallError(errno)) {
		c.invoke("set_robust_list.ok.same", unix.SYS_SET_ROBUST_LIST, head, size)
		c.invoke("set_robust_list.error.short", unix.SYS_SET_ROBUST_LIST, head, size-1)
		c.invoke("set_robust_list.edge.oversize", unix.SYS_SET_ROBUST_LIST, head, size+1)
	}
	c.invoke("get_robust_list.error.missing", unix.SYS_GET_ROBUST_LIST, 1<<30, uintptr(unsafe.Pointer(&head)), uintptr(unsafe.Pointer(&size)))
	c.invoke("get_robust_list.edge.null_head", unix.SYS_GET_ROBUST_LIST, 0, 0, uintptr(unsafe.Pointer(&size)))
	c.evidence("getpid", "ok", "thread.same_pid")
	c.evidence("gettid", "ok", "thread.distinct_tid")
	pid, ppid := unix.Getpid(), unix.Getppid()
	c.record("sys.getppid.ok.distinct", ppid >= 0 && ppid != pid, nil)
	ids := make(chan [3]int)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		ids <- [3]int{unix.Getpid(), unix.Getppid(), unix.Gettid()}
	}()
	other := <-ids
	c.record("sys.getppid.edge.sibling", other[1] == ppid, nil)
	c.record("sys.getpid.edge.parent_distinct", other[0] != ppid, nil)
	c.record("sys.gettid.edge.group_member", other[2] != unix.Gettid() && other[0] == pid, nil)
	for name, nr := range map[string]uintptr{"getpgid": unix.SYS_GETPGID, "getsid": unix.SYS_GETSID} {
		id, _, errno := unix.Syscall(nr, 0, 0, 0)
		c.record("sys."+name+".ok.self", int(id) >= 0, syscallError(errno))
		explicit, _, errno := unix.Syscall(nr, uintptr(pid), 0, 0)
		c.record("sys."+name+".edge.explicit", id == explicit, syscallError(errno))
		c.invoke(name+".error.missing", nr, 1<<30)
	}
	c.invoke("setpgid.error.missing", unix.SYS_SETPGID, 1<<30, 0)
	c.invoke("setpgid.edge.negative_group", unix.SYS_SETPGID, 0, ^uintptr(0))
}

func (c checks) taskSignals() {
	pid, tid := uintptr(unix.Getpid()), uintptr(unix.Gettid())
	c.invoke("kill.ok.probe", unix.SYS_KILL, pid, 0)
	c.invoke("kill.error.signal", unix.SYS_KILL, pid, 65)
	c.invoke("kill.edge.group", unix.SYS_KILL, 0, 0)
	c.invoke("tkill.ok.probe", unix.SYS_TKILL, tid, 0)
	c.invoke("tkill.error.signal", unix.SYS_TKILL, tid, 65)
	c.invoke("tkill.edge.zero_tid", unix.SYS_TKILL, 0, 0)
	c.evidence("tgkill", "ok", "signal.tgkill")
	c.evidence("tgkill", "edge", "signal.probe_thread")
	c.invoke("tgkill.error.mismatch", unix.SYS_TGKILL, 1<<30, tid, 0)
	info := [32]int32{2: -1, 4: int32(pid), 5: int32(unix.Getuid())} // SI_QUEUE
	c.invoke("rt_sigqueueinfo.ok.probe", unix.SYS_RT_SIGQUEUEINFO, pid, 0, uintptr(unsafe.Pointer(&info)))
	c.invoke("rt_sigqueueinfo.error.null", unix.SYS_RT_SIGQUEUEINFO, pid, 0, 0)
	c.invoke("rt_sigqueueinfo.edge.signal", unix.SYS_RT_SIGQUEUEINFO, pid, 65, uintptr(unsafe.Pointer(&info)))
	c.invoke("rt_tgsigqueueinfo.ok.probe", unix.SYS_RT_TGSIGQUEUEINFO, pid, tid, 0, uintptr(unsafe.Pointer(&info)))
	c.invoke("rt_tgsigqueueinfo.error.null", unix.SYS_RT_TGSIGQUEUEINFO, pid, tid, 0, 0)
	c.invoke("rt_tgsigqueueinfo.edge.signal", unix.SYS_RT_TGSIGQUEUEINFO, pid, tid, 65, uintptr(unsafe.Pointer(&info)))

	var stack [3]uintptr
	c.invoke("sigaltstack.ok.query", unix.SYS_SIGALTSTACK, 0, uintptr(unsafe.Pointer(&stack)))
	invalid := [3]uintptr{1: 4}
	c.invoke("sigaltstack.error.flags", unix.SYS_SIGALTSTACK, uintptr(unsafe.Pointer(&invalid)), 0)
	tiny := [3]uintptr{0: 1, 2: 1}
	c.invoke("sigaltstack.edge.too_small", unix.SYS_SIGALTSTACK, uintptr(unsafe.Pointer(&tiny)), 0)
	c.invoke("sigaltstack.edge.bad_input", unix.SYS_SIGALTSTACK, 1, 0)
	c.invoke("sigaltstack.ok.restore", unix.SYS_SIGALTSTACK, uintptr(unsafe.Pointer(&stack)), 0)
	c.invoke("sigaltstack.error.bad_output", unix.SYS_SIGALTSTACK, 0, 1)
	c.invoke("sigaltstack.edge.null", unix.SYS_SIGALTSTACK)
	c.invoke("rt_sigsuspend.error.bad_mask", unix.SYS_RT_SIGSUSPEND, 1, 8)
	c.invoke("rt_sigsuspend.edge.short", unix.SYS_RT_SIGSUSPEND, 0, 7)

	var action [4]uintptr
	c.invoke("rt_sigaction.ok.query", unix.SYS_RT_SIGACTION, uintptr(unix.SIGUSR1), 0, uintptr(unsafe.Pointer(&action)), 8)
	c.invoke("rt_sigaction.edge.invalid_and_pointer", unix.SYS_RT_SIGACTION, 65, 1, 0, 8)
	c.invoke("rt_sigaction.error.signal", unix.SYS_RT_SIGACTION, 65, 0, 0, 8)
	c.invoke("rt_sigaction.edge.highest", unix.SYS_RT_SIGACTION, 64, 0, uintptr(unsafe.Pointer(&action)), 8)
	c.invoke("rt_sigprocmask.error.short", unix.SYS_RT_SIGPROCMASK, 0, 0, 0, 7)
	c.invoke("rt_sigprocmask.edge.ignored_how", unix.SYS_RT_SIGPROCMASK, 42, 0, 0, 8)
	c.invoke("rt_sigpending.error.oversize", unix.SYS_RT_SIGPENDING, 0, 9)
	c.invoke("rt_sigpending.edge.zero", unix.SYS_RT_SIGPENDING, 0, 0)
	var short = ^uint64(0)
	_, _, errno := unix.Syscall(unix.SYS_RT_SIGPENDING, uintptr(unsafe.Pointer(&short)), 1, 0)
	c.record("sys.rt_sigpending.edge.short", short, syscallError(errno))

	ch := make(chan os.Signal, 1)
	signal.Notify(ch, unix.SIGUSR1)
	defer signal.Stop(ch)
	var previous uint64
	mask, timeout := uint64(1)<<(unix.SIGUSR1-1), unix.Timespec{}
	c.invoke("rt_sigtimedwait.error.short", unix.SYS_RT_SIGTIMEDWAIT, uintptr(unsafe.Pointer(&mask)), 0, uintptr(unsafe.Pointer(&timeout)), 7)
	c.invoke("rt_sigtimedwait.edge.poll", unix.SYS_RT_SIGTIMEDWAIT, uintptr(unsafe.Pointer(&mask)), 0, uintptr(unsafe.Pointer(&timeout)), 8)
	if _, errno := c.invoke("rt_sigprocmask.ok.block", unix.SYS_RT_SIGPROCMASK, unix.SIG_BLOCK, uintptr(unsafe.Pointer(&mask)), uintptr(unsafe.Pointer(&previous)), 8); errno != 0 {
		return
	}
	defer unix.Syscall6(unix.SYS_RT_SIGPROCMASK, unix.SIG_SETMASK, uintptr(unsafe.Pointer(&previous)), 0, 8, 0, 0)
	if unix.Tgkill(int(pid), int(tid), unix.SIGUSR1) != nil {
		return
	}
	var pending uint64
	_, _, errno = unix.Syscall(unix.SYS_RT_SIGPENDING, uintptr(unsafe.Pointer(&pending)), 8, 0)
	c.record("sys.rt_sigpending.ok.blocked", pending&mask == mask, syscallError(errno))
	c.invoke("rt_sigtimedwait.ok.consume", unix.SYS_RT_SIGTIMEDWAIT, uintptr(unsafe.Pointer(&mask)), 0, uintptr(unsafe.Pointer(&timeout)), 8)
	if unix.Tgkill(int(pid), int(tid), unix.SIGUSR1) == nil {
		release := ^mask
		_, suspended := c.invoke("rt_sigsuspend.ok.interrupted", unix.SYS_RT_SIGSUSPEND, uintptr(unsafe.Pointer(&release)), 8)
		var blocked uint64
		_, _, errno = unix.Syscall6(unix.SYS_RT_SIGPROCMASK, 0, 0, uintptr(unsafe.Pointer(&blocked)), 8, 0, 0)
		restored := blocked == previous|mask
		c.record("sys.rt_sigprocmask.edge.after_suspend", restored, syscallError(errno))
		c.record("signal.sigsuspend_verified", suspended == unix.EINTR && errno == 0 && restored && receivedUSR1(ch), nil)
	}
}

func receivedUSR1(ch <-chan os.Signal) bool {
	select {
	case got := <-ch:
		return got == unix.SIGUSR1
	case <-time.After(3 * time.Second):
		return false
	}
}
