package linux

import (
	"math/bits"
	"time"
)

type signalInfo struct {
	PID, UID uint32
	Code     int32
	Status   uint32
}

func (t *task) signal(sig int) { t.queueSignal(sig, signalInfo{}) }

func (t *task) ignored(sig int) bool {
	handler := t.Actions[sig][0]
	return handler == 1 || handler == 0 && (sig == 17 || sig == 18 || sig == 23 || sig == 28)
}

func (t *task) queueSignal(sig int, info signalInfo) {
	if sig <= 0 || sig > 64 || t.Exited {
		return
	}
	switch sig {
	case 9:
		t.exit(137, 9, nil)
		return
	case 18:
		t.Stopped = false
	case 19:
		t.Stopped = true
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
	return q[0]
}

// The arm64 rt_sigframe contains siginfo, ucontext and the aligned FPSIMD record.
const (
	contextOff = 128
	machineOff = contextOff + 176
	vectorOff  = machineOff + 288
	frameSize  = vectorOff + 4096
)

func (t *task) deliver() {
	mask := t.Mask
	interrupted := false
	if t.waiting {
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
		case 133:
			ptr = t.X[0]
		}
		if ptr != 0 {
			mask = t.Uint64(ptr)
			interrupted = true
		}
	}
	active := t.Pending &^ mask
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
		t.exit(128+sig, sig, nil)
		return
	}
	if t.waiting && (interrupted || a[1]&0x10000000 == 0) {
		t.PC += 4
		t.X[0] = ^uint64(3)
		t.Until = time.Time{}
		t.Futex = 0
		t.Woken = false
	}
	t.waiting = false
	sp := t.X[31]
	if a[1]&0x8000000 != 0 && t.AltStack[0] != 0 && t.AltStack[1]&2 == 0 && (sp < t.AltStack[0] || sp >= t.AltStack[0]+t.AltStack[2]) {
		sp = t.AltStack[0] + t.AltStack[2]
	}
	frame := (sp - frameSize) &^ 15
	b := make([]byte, frameSize)
	le.PutUint32(b, uint32(sig))
	le.PutUint32(b[8:], uint32(info.Code))
	le.PutUint32(b[16:], info.PID)
	le.PutUint32(b[20:], info.UID)
	le.PutUint32(b[24:], info.Status)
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
	t.Mask |= a[3]
	if a[1]&0x40000000 == 0 {
		t.Mask |= bit
	}
	if a[1]&0x80000000 != 0 {
		t.Actions[sig] = [4]uint64{}
	}
}
func (t *task) sigreturn() int64 {
	b := make([]byte, frameSize)
	if !t.Read(t.X[31], b) {
		t.exit(139, 11, nil)
		return resume
	}
	t.Mask = le.Uint64(b[contextOff+40:])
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
