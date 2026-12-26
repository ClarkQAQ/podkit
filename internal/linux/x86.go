package linux

import (
	"fmt"
	"slices"
	"time"

	"github.com/ClarkQAQ/podkit/internal/jitx86"
	"github.com/ClarkQAQ/podkit/internal/x86"
)

func (t *task) syncX86() {
	t.PC, t.X[31] = t.X86.RIP, t.X86.R[4]
}

func (k *Kernel) x86Engine() *jitx86.Engine {
	if k.xjit == nil && !k.Interpret {
		if k.CPUs > 1 {
			k.xjit = k.xcache.Engine()
		} else {
			k.xjit = new(jitx86.Engine)
		}
	}
	return k.xjit
}
func (s *Stats) collectX86(e *jitx86.Engine) {
	if e != nil {
		s.Blocks += e.Blocks
		s.Compiled += e.Compiled
		s.CompileNanos += e.CompileNanos
	}
}
func (t *task) tickX86(budget int) {
	c := t.X86
	c.RIP = t.PC
	defer t.syncX86()
	if t.X86Trace != nil && t.resumeTracedX86() {
		return
	}
	j := t.x86Engine()
	if j != nil {
		j.BeginSpace(t.Space)
	}
	for budget > 0 {
		if j != nil {
			n, fallback := j.RunUntilFallback(c, t.Space, budget)
			budget -= n
			t.stats.Native += uint64(n)
			if !fallback {
				return
			}
		}
		version := t.Version
		pc := c.RIP
		retired, err := c.StepBudget(t.Space, budget)
		budget -= retired
		if j != nil && version != t.Version {
			j.Begin()
		}
		t.stats.Interpreted += uint64(retired)
		if err == nil {
			continue
		}
		t.syncX86()
		if err == x86.ErrSyscall {
			t.UserMode = false
			t.dispatchX86(pc)
			return
		}
		sig := 4
		info := signalInfo{Code: 1}
		switch err {
		case x86.ErrProtection:
			sig, info.Code, t.Fault = 11, 128, 0
		case x86.ErrFault:
			if key, denied := t.KeyFault(); denied {
				info.Code, info.Status = 4, uint32(key) // SEGV_PKUERR
				t.FaultAccess = 0
			} else if t.handlePageFault(false) {
				return
			}
			sig = 11
		case x86.ErrDivide:
			sig = 8
		case x86.ErrBreakpoint:
			sig = 5
		}
		if t.Actions[sig][0] > 1 && t.Mask&(1<<(sig-1)) == 0 {
			addr := pc
			if sig == 11 {
				addr = t.Fault
			}
			info.PID, info.UID = uint32(addr), uint32(addr>>32)
			t.queueSignal(sig, info)
			return
		}
		i, _ := x86.DecodeAt(t.Space, pc)
		t.exit(128+sig, sig, fmt.Errorf("%s: %w at rip=%#x insn=%s address=%#x", t.Exe, err, pc, i.String(), t.Fault))
		return
	}
}

func (t *task) x86Args() [6]uint64 {
	r := &t.X86.R
	return [6]uint64{r[7], r[6], r[2], r[10], r[8], r[9]}
}

func (t *task) dispatchX86(pc uint64) {
	c := t.X86
	t.X86Call = c.R[0]
	if t.Ptrace != nil && t.traceEnter(pc) {
		t.X86Trace = &x86TraceCall{PC: pc, Next: c.RIP}
		c.RIP, c.R[0] = pc, ^uint64(37) // -ENOSYS at syscall entry
		return
	}
	t.callX86(pc, nil)
}

func (t *task) callX86(pc uint64, traced *x86TraceCall) {
	t.UserMode = false
	c := t.X86
	num := uint64(uint32(t.X86Call))
	args := t.x86Args()
	call, converted := translateX86(num, args)
	t.X[8] = call
	copy(t.X[:6], converted[:])
	var ret int64
	suppressed := traced != nil && int32(num) == -1
	blocked := suppressed
	if suppressed {
		ret = int64(c.R[0])
	} else if t.SeccompMode != 0 {
		ret, blocked = t.filterCall(num, c.RIP, args)
		if blocked && t.Ptrace != nil && t.Ptrace.Phase == 3 {
			t.X86Trace = &x86TraceCall{PC: pc, Next: c.RIP}
			c.RIP, c.R[0] = pc, ^uint64(37)
			return
		}
	}
	if !blocked && call == ^uint64(0) {
		ret = t.legacyX86(num, args)
	} else if !blocked {
		ret = t.syscall(call, converted)
		if ret == -14 {
			t.handlePageFault(true)
		}
		if call == 25 && args[1] == 3 && ret >= 0 {
			ret = int64(x86FileFlags(uint64(ret)))
		}
	}
	if t.Trace != nil && !t.waiting {
		fmt.Fprintf(t.Trace, "[%d] %x syscall %d %x = %d\n", t.ID, pc, num, args, ret)
	}
	if t.waiting {
		t.X86Trace = traced
		if traced != nil {
			c.R[0] = t.X86Call
		}
		c.RIP = pc
		return
	}
	if t.SeccompWait != nil {
		t.clearSeccompWait()
	}
	if t.Exited {
		return
	}
	if ret != resume {
		c.R[0] = uint64(ret)
		t.X[0] = uint64(ret)
	}
	if t.Ptrace != nil {
		t.traceLeave(call, ret)
	}
}

// O_DIRECTORY/O_NOFOLLOW and O_DIRECT/O_LARGEFILE exchange bit pairs.
func x86FileFlags(v uint64) uint64 {
	return v&^0x3c000 | (v&0x30000)>>2 | (v&0xc000)<<2
}

func translateX86(num uint64, args [6]uint64) (uint64, [6]uint64) {
	a, b, c, d, e := args[0], args[1], args[2], args[3], args[4]
	switch num {
	case 2:
		return 56, [6]uint64{atCWD, a, x86FileFlags(b), c}
	case 4, 6:
		return 79, [6]uint64{atCWD, a, b, (num - 4) << 7}
	case 21:
		return 48, [6]uint64{atCWD, a, b}
	case 22:
		return 59, [6]uint64{a}
	case 33:
		if a != b {
			return 24, [6]uint64{a, b}
		}
	case 56:
		args[3], args[4] = e, d
	case 57:
		return 220, [6]uint64{17}
	case 58:
		return 220, [6]uint64{0x4111}
	case 72:
		if b == 4 {
			args[2] = x86FileFlags(c)
		}
	case 82:
		return 38, [6]uint64{atCWD, a, atCWD, b}
	case 83:
		return 34, [6]uint64{atCWD, a, b}
	case 84:
		return 35, [6]uint64{atCWD, a, 512}
	case 85:
		return 56, [6]uint64{atCWD, a, 0x241, b}
	case 86:
		return 37, [6]uint64{atCWD, a, atCWD, b}
	case 87:
		return 35, [6]uint64{atCWD, a}
	case 88:
		return 36, [6]uint64{a, atCWD, b}
	case 89:
		return 78, [6]uint64{atCWD, a, b, c}
	case 90:
		return 53, [6]uint64{atCWD, a, b}
	case 92, 94:
		return 54, [6]uint64{atCWD, a, b, c, (num - 92) << 7}
	case 111:
		return 155, [6]uint64{}
	case 133:
		return 33, [6]uint64{atCWD, a, b, c}
	case 213:
		if int32(a) > 0 {
			return 20, [6]uint64{}
		}
	case 232:
		return 22, [6]uint64{a, b, c, d}
	case 253:
		return 26, [6]uint64{}
	case 257, 304:
		args[2] = x86FileFlags(c)
	case 282:
		return 74, [6]uint64{a, b, c}
	case 284:
		return 19, [6]uint64{a}
	case 293, 300: // pipe2, fanotify_init
		args[1] = x86FileFlags(b)
	}
	if num >= 424 && num <= 472 {
		return num, args
	}
	if num < uint64(len(x86Numbers)) && (x86Numbers[num] != 0 || num == 206) {
		return uint64(x86Numbers[num]), args
	}
	return ^uint64(0), args
}

func (t *task) legacyX86(num uint64, args [6]uint64) int64 {
	if t.Space != nil && t.HasSecrets() {
		defer t.BeginUserCopy(t.limit(8)[0])()
	}
	a, b, c, d, e := args[0], args[1], args[2], args[3], args[4]
	switch num {
	case 7:
		return t.pollReady(true, a, b, 0, 0, int32(c) >= 0, time.Duration(int32(c))*time.Millisecond)
	case 23:
		var delay time.Duration
		if e != 0 {
			var tv [16]byte
			if !t.Read(e, tv[:]) {
				return -14
			}
			delay = time.Duration(le.Uint64(tv[:]))*time.Second + time.Duration(le.Uint64(tv[8:]))*time.Microsecond
			if delay < 0 {
				return -22
			}
		}
		return t.pollReady(false, a, b, c, d, e != 0, delay)
	case 33:
		if t.fds[int(a)] == nil {
			return -9
		}
		return int64(a)
	case 34:
		return t.block()
	case 37:
		timer := &t.processTimers().Interval[0]
		_, _, left := timer.state(t.Kernel)
		*timer = intervalTimer{}
		if seconds := uint32(a); seconds != 0 {
			timer.Deadline = addDuration(timer.now(t.Kernel), time.Duration(seconds)*time.Second)
		}
		remaining := left / time.Second
		if left%time.Second >= time.Second/2 || remaining == 0 && left > 0 {
			remaining++
		}
		return int64(remaining)
	case 78:
		return t.dirents(t.fds[int(a)], b, c, true)
	case 132, 235:
		return t.x86FileTime(atCWD, a, b, num == 132)
	case 136: // ustat uses the device number returned by stat.
		if uint32(a) != 1 {
			return -22
		}
		_, free := t.mountBlocks(mountFor(t.mountTable(), "/"))
		var stat [32]byte
		le.PutUint32(stat[:], uint32(free))
		le.PutUint64(stat[8:], freeInodes)
		return t.copyout(b, stat[:])
	case 139: // sysfs enumerates the same ordered types as /proc/filesystems.
		switch int32(a) {
		case 1:
			name, ok := t.String(b)
			if !ok {
				return -14
			}
			if i := slices.Index(filesystemTypes[:], name); i >= 0 {
				return int64(i)
			}
		case 2:
			if b < uint64(len(filesystemTypes)) {
				return t.copyout(c, []byte(filesystemTypes[b]+"\x00"))
			}
		case 3:
			return int64(len(filesystemTypes))
		}
		return -22
	case 261:
		return t.x86FileTime(a, b, c, false)
	case 154:
		return int64(uint32(t.modifyLDT(uint32(a), b, c)))
	case 158:
		switch a {
		case 0x1001, 0x1002:
			if b >= 1<<47 {
				return -1
			}
			if a == 0x1001 {
				t.X86.GS = b
			} else {
				t.X86.FS = b
			}
			return 0
		case 0x1011: // ARCH_GET_CPUID
			return 1
		case 0x1003:
			return t.words(b, t.X86.FS)
		case 0x1004:
			return t.words(b, t.X86.GS)
		}
		return -22
	case 172:
		return t.ioPrivilege(uint32(a))
	case 173:
		return t.ioPermission(a, b, uint32(c) != 0)
	case 201:
		now := t.realtime() / int64(time.Second)
		if a != 0 && !t.Put64(a, uint64(now)) {
			return -14
		}
		return now
	case 213:
		return -22
	case 335:
		return t.invalidReturnProbe()
	case 336:
		// uprobe accepts only calls from a kernel-installed trampoline.
		return -71 // EPROTO
	}
	return -38
}

func (t *task) x86FileTime(fd, path, ptr uint64, seconds bool) int64 {
	now := t.realtime()
	times := [2]int64{now, now}
	if ptr != 0 {
		var data [32]byte
		stride := 16
		if seconds {
			stride = 8
		}
		if !t.Read(ptr, data[:stride*2]) {
			return -14
		}
		for i := range times {
			b := data[i*stride:]
			times[i] = int64(le.Uint64(b)) * int64(time.Second)
			if !seconds {
				usec := le.Uint64(b[8:])
				if usec >= 1000000 {
					return -22
				}
				times[i] += int64(usec) * int64(time.Microsecond)
			}
		}
	}
	if path == 0 {
		f := t.fds[int(fd)]
		if f == nil || f.node == nil {
			return -9
		}
		return t.pathResult(f.node.Path(), inAttrib, f.node.Chtimes(times[0], times[1]))
	}
	name, ok := t.String(path)
	if !ok {
		return -14
	}
	resolved, code := t.resolveName(fd, name, true, 0)
	if code != 0 {
		return code
	}
	n, err := t.fs().Lookup(resolved, true)
	if err != nil {
		return errno(err)
	}
	return t.pathResult(n.Path(), inAttrib, n.Chtimes(times[0], times[1]))
}
