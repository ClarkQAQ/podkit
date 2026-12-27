package linux

import (
	"math/bits"
	"time"

	"github.com/ClarkQAQ/podkit/internal/memory"
)

type signalInfo struct {
	PID, UID               uint32
	Errno, Code            int32
	Status                 uint32
	Value, Utime, CallAddr uint64
	TimerID, Overrun       int32
}

const unmaskable = 1<<8 | 1<<18

func (info signalInfo) encode(sig int, b []byte) {
	le.PutUint32(b, uint32(sig))
	le.PutUint32(b[4:], uint32(info.Errno))
	le.PutUint32(b[8:], uint32(info.Code))
	if sig == 31 && info.Code == 1 {
		le.PutUint64(b[16:], info.CallAddr)
	} else if info.Code == -2 { // SI_TIMER
		le.PutUint32(b[16:], uint32(info.TimerID))
		le.PutUint32(b[20:], uint32(info.Overrun))
	} else {
		le.PutUint32(b[16:], info.PID)
		le.PutUint32(b[20:], info.UID)
	}
	le.PutUint64(b[24:], info.Value)
	if sig == 11 && info.Code == 4 {
		le.PutUint32(b[32:], info.Status) // si_pkey
	}
	if sig == 17 && info.Code > 0 {
		le.PutUint32(b[24:], info.Status)
		le.PutUint64(b[32:], info.Utime)
	}
}

func (t *task) putSiginfo(ptr uint64, sig int, info signalInfo) int64 {
	var record [128]byte
	info.encode(sig, record[:])
	return t.copyout(ptr, record[:])
}

func (t *task) signalTarget(sig int) *task {
	target := t.leader()
	if target.Exited || target.suspended() {
		target = t
	}
	if target.wantsSignal(sig) {
		return target
	}
	for _, thread := range t.tasks {
		if thread.Group == t.Group && !thread.Exited && !thread.suspended() && thread.wantsSignal(sig) {
			return thread
		}
	}
	return target
}

func (t *task) wantsSignal(sig int) bool {
	mask := uint64(1) << (sig - 1)
	if t.waiting && t.X[8] == 137 && t.Uint64(t.X[0])&mask != 0 {
		return true
	}
	return t.signalMask()&mask == 0
}

func (t *task) sendSignal(num, a, b, c, d uint64) int64 {
	id, sig := int(int32(a)), int(int32(b))
	group, ptr := 0, c
	if num == 131 || num == 240 {
		group, id, sig, ptr = id, sig, int(int32(c)), d
		if group <= 0 {
			return -22
		}
	}
	if sig < 0 || sig > 64 || num != 129 && id <= 0 {
		return -22
	}
	info := signalInfo{PID: uint32(t.Group), UID: t.UID}
	switch num {
	case 130, 131:
		info.Code = -6 // SI_TKILL
	case 138, 240:
		var data [128]byte
		if !t.Read(ptr, data[:]) {
			return -14
		}
		info.Errno, info.Code = int32(le.Uint32(data[4:])), int32(le.Uint32(data[8:]))
		if (info.Code >= 0 || info.Code == -6) && id != t.ID {
			return -1
		}
		info.PID, info.UID = le.Uint32(data[16:]), le.Uint32(data[20:])
		info.Value = le.Uint64(data[24:])
	}
	if id > 0 {
		other := t.tasks[id]
		if other == nil || group != 0 && other.Group != group {
			return -3
		}
		if !t.landlockSignal(other) {
			return -1
		}
		if sig != 0 {
			if num == 129 || num == 138 {
				other = other.signalTarget(sig)
			}
			other.queueSignal(sig, info)
		}
		return 0
	}
	pgid := -id
	if id == 0 {
		pgid = t.pgid()
	} else if id == -1 {
		pgid = -1
	}
	return t.sendGroupSignal(pgid, sig, info)
}

func (t *task) sendGroupSignal(pgid, sig int, info signalInfo) int64 {
	result := int64(-3)
	for _, p := range t.tasks {
		if p.ID != p.Group || p.Exited {
			continue
		}
		if pgid == -1 {
			if p.ID == 1 || p.Group == t.Group {
				continue
			}
		} else if p.pgid() != pgid {
			continue
		}
		if !t.landlockSignal(p) {
			if result != 0 {
				result = -1
			}
			continue
		}
		if sig != 0 {
			p.signalTarget(sig).queueSignal(sig, info)
		}
		result = 0
	}
	return result
}

func (t *task) setAction(sig int, action [4]uint64) {
	t.Actions[sig] = action
	for _, thread := range t.tasks {
		if thread.Group == t.Group {
			thread.Actions[sig] = action
		}
	}
}

func (t *task) sigaltstack(ptr, old uint64) int64 {
	const (
		disable    = 2
		autoDisarm = 1 << 31
	)
	prev := t.AltStack
	prev[1] &= autoDisarm
	sp := t.X[31]
	onStack := prev[1] == 0 && sp > prev[0] && sp-prev[0] <= prev[2]
	if prev[2] == 0 {
		prev[1] |= disable
	} else if onStack {
		prev[1] |= 1
	}
	if ptr != 0 {
		var buf [24]byte
		if !t.Read(ptr, buf[:]) {
			return -14
		}
		if onStack {
			return -1
		}
		stack := [3]uint64{le.Uint64(buf[:]), uint64(le.Uint32(buf[8:])), le.Uint64(buf[16:])}
		switch stack[1] &^ autoDisarm {
		case disable:
			stack[0], stack[2] = 0, 0
		case 0, 1:
			minimum := uint64(5120)
			if t.isX86() {
				minimum = 2048
			}
			if stack[2] < minimum {
				return -12
			}
		default:
			return -22
		}
		t.AltStack = stack
	}
	if old != 0 {
		return t.words(old, prev[:]...)
	}
	return 0
}

func (t *task) sigaction(sig, ptr, old, size uint64) int64 {
	if size != 8 {
		return -22
	}
	var data [32]byte
	if ptr != 0 && !t.Read(ptr, data[:]) {
		return -14
	}
	sig = uint64(uint32(sig))
	if sig == 0 || sig > 64 || ptr != 0 && (sig == 9 || sig == 19) {
		return -22
	}
	previous := t.Actions[sig]
	if ptr != 0 {
		var action [4]uint64
		for i := range action {
			action[i] = le.Uint64(data[i*8:])
		}
		action[3] &^= unmaskable
		t.setAction(int(sig), action)
	}
	if old != 0 {
		return t.words(old, previous[:]...)
	}
	return 0
}

func (t *task) sigprocmask(how, ptr, old, size uint64) int64 {
	if size != 8 {
		return -22
	}
	previous := t.Mask
	if ptr != 0 {
		var data [8]byte
		if !t.Read(ptr, data[:]) {
			return -14
		}
		mask := le.Uint64(data[:]) &^ unmaskable
		switch how {
		case 0:
			t.Mask |= mask
		case 1:
			t.Mask &^= mask
		case 2:
			t.Mask = mask
		default:
			return -22
		}
	}
	if old != 0 {
		return t.words(old, previous)
	}
	return 0
}

func (t *task) sigtimedwait(ptr, info, timeout, size uint64) int64 {
	if size != 8 {
		return -22
	}
	var set [8]byte
	if !t.Read(ptr, set[:]) {
		return -14
	}
	var delay time.Duration
	if timeout != 0 {
		var err int64
		delay, err = t.readTimespec(timeout)
		if err != 0 {
			return err
		}
	}
	if ready := t.Pending & le.Uint64(set[:]) &^ unmaskable; ready != 0 {
		t.Until = time.Time{}
		sig := bits.TrailingZeros64(ready) + 1
		event := t.dequeueSignal(sig)
		if info != 0 && t.putSiginfo(info, sig, event) != 0 {
			return -14
		}
		return int64(sig)
	}
	if timeout != 0 && t.timeout(delay) {
		return -11
	}
	return t.blockOnEvent()
}

func (t *task) signal(sig int) { t.queueSignal(sig, signalInfo{}) }

func (t *task) catchFault(sig int, pc uint64, info signalInfo) bool {
	if t.Actions[sig][0] <= 1 || t.Mask&(1<<(sig-1)) != 0 {
		return false
	}
	addr := pc
	if sig == 11 {
		addr = t.Fault
		if info.Code == 1 && memory.Valid(addr, 1) && !t.Free(memory.Down(addr), 1) {
			info.Code = 2 // SEGV_ACCERR
		}
	}
	// si_addr occupies the same union bytes as si_pid and si_uid.
	info.PID, info.UID = uint32(addr), uint32(addr>>32)
	t.queueSignal(sig, info)
	return true
}

func (t *task) ignored(sig int) bool {
	handler := t.Actions[sig][0]
	return handler == 1 || handler == 0 && (sig == 17 || sig == 18 || sig == 23 || sig == 28)
}

func (t *task) fatalSignal(sig int) {
	leader := t.leader()
	for _, thread := range t.tasks {
		if thread.Group == t.Group && thread != leader {
			thread.exit(128+sig, sig, nil)
		}
	}
	if sig == 9 || !leader.traceExit(128+sig, sig) {
		leader.exit(128+sig, sig, nil)
	}
}

func (t *task) queueSignal(sig int, info signalInfo) {
	if sig <= 0 || sig > 64 || t.Exited {
		return
	}
	switch sig {
	case 9:
		t.fatalSignal(sig)
		return
	case 18:
		t.setStopped(false, sig)
	case 19:
		if t.Ptrace != nil {
			t.traceStop(19, 0)
			return
		}
		t.setStopped(true, sig)
		return
	}
	bit := uint64(1) << (sig - 1)
	if t.Mask&bit == 0 && t.ignored(sig) {
		return
	}
	// Standard signals coalesce. Linux real-time signals queue in arrival order.
	if sig < 32 && t.Pending&bit != 0 {
		return
	}
	if t.SignalQueue == nil {
		t.SignalQueue = make(map[int][]signalInfo)
	}
	t.SignalQueue[sig] = append(t.SignalQueue[sig], info)
	t.Pending |= bit
	if t.faultWait != nil && t.Mask&bit == 0 {
		t.cancelPageWait()
	}
	if t.waiting {
		notifyReady(t.wake)
		notifyReady(t.Kernel.ready)
	}
}

func (t *task) setStopped(stopped bool, sig int) {
	if t.Kernel == nil {
		t.Stopped = stopped
		return
	}
	leader := t.leader()
	if leader.Stopped == stopped {
		return
	}
	leader.ChildEvent = sig
	leader.Stopped = stopped
	for _, thread := range t.tasks {
		if thread.Group == t.Group {
			thread.Stopped = stopped
			// Keep the original deadline across stop/continue.
			if stopped && thread.waiting {
				switch thread.X[8] {
				case 98, 101, 115:
					if thread.X[8] == 115 && (thread.X[1]&1 != 0 || thread.Until.IsZero()) {
						continue
					}
					thread.Restart, thread.X[8] = thread.X[8], 128
					if thread.X86 != nil {
						thread.X86.R[0] = 219
					}
				}
			}
		}
	}
	leader.notifyParent()
}

func (t *task) dequeueSignal(sig int) signalInfo {
	q := t.SignalQueue[sig]
	if len(q) <= 1 {
		t.Pending &^= uint64(1) << (sig - 1)
		delete(t.SignalQueue, sig)
	} else {
		t.SignalQueue[sig] = q[1:]
	}
	if len(q) == 0 {
		return signalInfo{}
	}
	info := q[0]
	if info.Code == -2 && t.Timers != nil {
		if timer := t.Timers.POSIX[info.TimerID]; timer != nil {
			timer.Overrun = info.Overrun
		}
	}
	return info
}

// The arm64 rt_sigframe contains siginfo, ucontext and the aligned FPSIMD record.
const (
	contextOff = 128
	machineOff = contextOff + 176
	vectorOff  = machineOff + 288
	frameSize  = vectorOff + 4096
)

func (t *task) signalMask() uint64 {
	if n := t.SeccompWait; n != nil && !n.Continue {
		// Retire an already supplied result before delivering deferred signals.
		if n.Replied || n.Sent && n.WaitKillable {
			return ^uint64(unmaskable)
		}
		return t.Mask
	}
	if !t.waiting {
		return t.Mask
	}
	var ptr uint64
	switch t.X[8] {
	case 22, 441:
		ptr = t.X[4]
	case 72:
		if t.X[5] != 0 {
			ptr = t.Uint64(t.X[5])
		}
	case 73:
		ptr = t.X[3]
	case 292:
		if t.X[5] != 0 {
			ptr = t.Uint64(t.X[5])
		}
	case 426:
		ptr = t.X[4]
		if t.X[3]&8 != 0 {
			ptr = t.Uint64(ptr)
		}
	case 133:
		ptr = t.X[0]
	case 137: // Let sigtimedwait consume matching signals synchronously.
		return t.Mask | t.Uint64(t.X[0])
	}
	if ptr != 0 {
		return t.Uint64(ptr) &^ unmaskable
	}
	return t.Mask
}

func (t *task) interruptWait(restart bool) {
	if t.X86 != nil && t.X86Call == 34 { // pause is never restarted by SA_RESTART.
		restart = false
	}
	if tr := t.Ptrace; tr != nil {
		tr.Pending, tr.Recheck = false, false
	}
	if n := t.SeccompWait; n != nil {
		t.clearSeccompWait()
		if !n.Replied {
			if !restart {
				t.interruptResult(^uint64(3))
			}
			return
		}
	}
	if t.X[8] == 128 && (t.Restart == 98 || t.Restart == 101 || t.Restart == 115) {
		t.X[8], t.Restart = t.Restart, 0
	}
	result, interrupt := t.interruptSocket()
	if t.Woken && len(t.Futexes) != 0 {
		result, interrupt = uint64(t.FutexResult), true
	} else if t.X[8] == 98 && len(t.Futexes) != 0 && !t.Until.IsZero() {
		// Timed FUTEX_WAIT and FUTEX_WAIT_BITSET use restart_syscall
		// only when no signal handler runs.
		if w := t.Futexes[0]; !w.PI && w.RequeuePI == 0 {
			restart = false
		}
	}
	if t.X[8] == 426 && t.RingSubmitted != 0 {
		result, interrupt = t.RingSubmitted, true
		t.RingSubmitted = 0
	}
	if !interrupt {
		var remaining uint64
		switch t.X[8] {
		case 4, 22, 72, 73, 133, 137, 188, 189, 192, 193, 292, 426, 441:
		case 101:
			remaining = t.X[1]
		case 115:
			if t.X[1]&1 == 0 {
				remaining = t.X[3]
			}
		default:
			if restart {
				t.Until = time.Time{}
				t.clearFutex()
				return
			}
		}
		result = ^uint64(3) // -EINTR
		if remaining != 0 {
			left := max(time.Until(t.Until), 0)
			if t.SleepCPU != 0 {
				left = max(t.SleepCPU-t.processCPU(), 0)
			}
			if t.words(remaining, uint64(left/time.Second), uint64(left%time.Second)) != 0 {
				result = ^uint64(13) // -EFAULT
			}
		}
	}
	t.interruptResult(result)
}

func (t *task) interruptResult(result uint64) {
	if t.X86 != nil {
		t.X86.RIP, t.X86.R[0] = t.X86.R[1], result
		t.syncX86()
	} else {
		t.PC += 4
	}
	t.X[0] = result
	t.Until = time.Time{}
	t.SleepCPU = 0
	t.clearFutex()
}

func (t *task) deliver() {
	active := t.Pending &^ t.signalMask()
	if active == 0 {
		return
	}
	n := bits.TrailingZeros64(active)
	bit := uint64(1) << n
	sig := n + 1
	info := t.dequeueSignal(sig)
	a := t.Actions[sig]
	if t.ignored(sig) {
		return
	}
	if a[0] == 0 {
		if sig >= 20 && sig <= 22 {
			t.setStopped(true, sig)
		} else {
			t.fatalSignal(sig)
		}
		return
	}
	if t.waiting {
		t.interruptWait(a[1]&0x10000000 != 0)
	}
	t.cancelFIFO()
	t.LockWait = 0
	t.IPCWait = 0
	t.waiting = false
	sp := t.X[31]
	if a[1]&0x8000000 != 0 && t.AltStack[0] != 0 && t.AltStack[1]&2 == 0 && (sp < t.AltStack[0] || sp >= t.AltStack[0]+t.AltStack[2]) {
		sp = t.AltStack[0] + t.AltStack[2]
	}
	if t.X86 != nil {
		t.deliverX86(sig, info, a, sp)
	} else {
		t.deliverARM(sig, info, a, sp)
	}
	if t.Exited {
		return
	}
	t.Mask |= a[3]
	if a[1]&0x40000000 == 0 {
		t.Mask |= bit
	}
	if a[1]&0x80000000 != 0 {
		t.setAction(sig, [4]uint64{})
	}
}

func (t *task) deliverARM(sig int, info signalInfo, a [4]uint64, sp uint64) {
	frame := (sp - frameSize) &^ 15
	b := make([]byte, frameSize)
	info.encode(sig, b)
	if (sig == 11 || sig == 7) && info.Code > 0 {
		le.PutUint64(b[machineOff:], le.Uint64(b[16:]))
	}
	for i, v := range t.AltStack {
		le.PutUint64(b[contextOff+16+i*8:], v)
	}
	le.PutUint64(b[contextOff+40:], t.Mask)
	for i, v := range t.X {
		le.PutUint64(b[machineOff+8+i*8:], v)
	}
	le.PutUint64(b[machineOff+264:], t.PC)
	le.PutUint64(b[machineOff+272:], t.NZCV)
	le.PutUint32(b[vectorOff:], 0x46508001)
	le.PutUint32(b[vectorOff+4:], 528)
	le.PutUint32(b[vectorOff+8:], uint32(t.FPSR))
	le.PutUint32(b[vectorOff+12:], uint32(t.FPCR))
	for i, v := range t.V {
		copy(b[vectorOff+16+i*16:], v[:])
	}
	if !t.Write(frame, b) {
		t.exit(139, 11, nil)
		return
	}
	ret := a[2]
	if ret == 0 || a[1]&0x4000000 == 0 {
		const address = 0x7fffff0000
		ret = address
		if t.PageAt(address) == nil {
			if !t.Map(address, 4096, 5, false) || !t.Load(address, []byte{0x68, 0x11, 0x80, 0xd2, 1, 0, 0, 0xd4}) {
				t.exit(139, 11, nil)
				return
			}
		}
	}
	t.X[0], t.X[1], t.X[2] = uint64(sig), frame, frame+contextOff
	t.X[30], t.X[31], t.PC = ret, frame, a[0]
}
func (t *task) sigreturn() int64 {
	t.Restart = 0
	if t.X86 != nil {
		return t.sigreturnX86()
	}
	b := make([]byte, frameSize)
	if !t.Read(t.X[31], b) {
		t.exit(139, 11, nil)
		return resume
	}
	t.Mask = le.Uint64(b[contextOff+40:]) &^ unmaskable
	for i := range t.X {
		t.X[i] = le.Uint64(b[machineOff+8+i*8:])
	}
	t.PC = le.Uint64(b[machineOff+264:])
	t.NZCV = le.Uint64(b[machineOff+272:]) & 0xf0000000
	t.FPSR = uint64(le.Uint32(b[vectorOff+8:]))
	t.FPCR = uint64(le.Uint32(b[vectorOff+12:]))
	for i := range t.V {
		copy(t.V[i][:], b[vectorOff+16+i*16:])
	}
	return resume
}
