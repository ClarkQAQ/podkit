package linux

const (
	ptraceTraceExit = 0x40
	ptraceSeccomp   = 0x80
	ptraceOptions   = 1 | 16 | ptraceTraceExit | ptraceSeccomp
	ptraceExitStop  = 5 | 6<<8
)

// Tracing uses the guest task table and the same wait queue as job control.
type traceState struct {
	Tracer, Stop              int
	SeccompData               uint32
	Recheck                   bool
	Syscalls, Pending, Seized bool
	Options                   uint64
	ExitStatus                uint32
	Phase                     uint8
	Segments                  [6]uint16 // x86 CS, SS, DS, ES, FS and GS selectors
}

func (t *task) traceExit(code, sig int) bool {
	tr := t.Ptrace
	if tr == nil || tr.Options&ptraceTraceExit == 0 || tr.Stop == ptraceExitStop {
		return false
	}
	tr.ExitStatus = uint32(code << 8)
	if sig != 0 {
		tr.ExitStatus = uint32(sig)
	}
	t.traceStop(ptraceExitStop, 0)
	return true
}

func (t *task) finishTraceExit() {
	status := t.Ptrace.ExitStatus
	t.Ptrace = nil
	if sig := int(status & 0x7f); sig != 0 {
		t.exit(128+sig, sig, nil)
	} else {
		t.exit(int(status>>8), 0, nil)
	}
}

func (t *task) traceStop(sig int, phase uint8) {
	tr := t.Ptrace
	tr.Stop, tr.Phase = sig, phase
	if (phase == 1 || phase == 2) && tr.Options&1 != 0 {
		tr.Stop |= 0x80
	}
	t.ChildEvent = tr.Stop
	t.notifyParent()
}
func (t *task) traceEnter(pc uint64) bool {
	tr := t.Ptrace
	if tr == nil || !tr.Syscalls || tr.Pending {
		return false
	}
	t.PC = pc
	tr.Pending = true
	t.traceStop(5, 1)
	return true
}
func (t *task) traceLeave(num uint64, ret int64) {
	tr := t.Ptrace
	tr.Pending, tr.Recheck = false, false
	if tr.Stop != 0 {
		return
	}
	if (num == 221 || num == 281) && ret == resume {
		sig := 5
		if tr.Options&16 != 0 {
			sig |= 4 << 8
		}
		t.traceStop(sig, 0)
	} else if tr.Syscalls {
		t.traceStop(5, 2)
	}
}

func (t *task) ptrace(req, pid, addr, data uint64) int64 {
	if req == 0 { // TRACEME
		if t.Ptrace != nil || t.tasks[t.Parent] == nil || !t.tasks[t.Parent].landlockTrace(t) {
			return -1
		}
		t.Ptrace = &traceState{Tracer: t.Parent}
		return 0
	}
	p := t.tasks[int(pid)]
	if p == nil || p.Exited || p.Space == nil {
		return -3
	}
	tr := p.Ptrace
	if req == 16 || req == 0x4206 { // ATTACH, SEIZE
		if tr != nil || p.Group == t.Group || !t.landlockTrace(p) {
			return -1
		}
		if p.Parent != t.ID || p.ID != p.Group {
			return -95
		}
		if req == 0x4206 && (addr != 0 || data&^ptraceOptions != 0) {
			return -22
		}
		p.Ptrace = &traceState{Tracer: t.ID, Seized: req == 0x4206}
		if req == 16 {
			p.traceStop(19, 0)
		} else {
			p.Ptrace.Options = data
		}
		return 0
	}
	if tr == nil || tr.Tracer != t.ID {
		return -3
	}
	if req == 0x4207 && tr.Seized {
		if tr.Stop == 0 {
			p.traceStop(5|128<<8, 0)
		}
		return 0
	}
	if tr.Stop == 0 {
		return -3
	}
	switch req {
	case 1, 2: // PEEKTEXT, PEEKDATA
		var word [8]byte
		if p.PinnableBytes(addr, 8) != 8 || !p.Read(addr, word[:]) {
			return -5
		}
		return t.copyout(data, word[:])
	case 4, 5:
		if p.PinnableBytes(addr, 8) != 8 || !p.Put64(addr, data) {
			return -5
		}
		return 0
	case 7, 17, 24: // CONT, DETACH, SYSCALL
		if data > 64 {
			return -5
		}
		if tr.Stop == ptraceExitStop {
			p.finishTraceExit()
			return 0
		}
		p.ChildEvent, tr.Stop, tr.Phase = 0, 0, 0
		tr.Syscalls = req == 24
		if req == 17 {
			p.Ptrace = nil
		}
		if data != 0 {
			p.signal(int(data))
		}
		return 0
	case 8:
		p.signal(9)
		return 0
	case 0x4200:
		if data&^ptraceOptions != 0 {
			return -22
		}
		tr.Options = data
		return 0
	case 0x4201:
		if tr.Stop == ptraceExitStop {
			return t.words(data, uint64(tr.ExitStatus))
		}
		if tr.Stop == 5|4<<8 {
			return t.words(data, uint64(p.ID))
		}
		if tr.Phase == 3 {
			return t.words(data, uint64(tr.SeccompData))
		}
		if tr.Phase == 1 || tr.Phase == 2 {
			return t.words(data, uint64(tr.Phase))
		}
		return t.words(data, 0)
	case 0x4202:
		return t.putSiginfo(data, tr.Stop&0x7f, signalInfo{PID: uint32(p.ID), UID: p.UID, Code: int32(tr.Stop)})
	case 0x4204, 0x4205:
		return t.traceRegs(p, req == 0x4205, addr, data)
	case 0x420e:
		return t.traceInfo(p, addr, data)
	default:
		if p.X86 != nil {
			return t.ptraceX86(p, req, addr, data)
		}
		return -95
	}
}

func (p *task) tracePC() uint64 {
	if p.X86Trace != nil {
		return p.X86Trace.Next
	}
	if p.Ptrace.Phase == 1 || p.Ptrace.Phase == 3 {
		return p.PC + 4
	}
	return p.PC
}

func (t *task) traceRegs(p *task, set bool, kind, ptr uint64) int64 {
	var vec [16]byte
	if !t.Read(ptr, vec[:]) {
		return -14
	}
	addr, size := le.Uint64(vec[:]), le.Uint64(vec[8:])
	if size%8 != 0 {
		return -22
	}
	if p.X86 != nil {
		n, err := t.traceX86Regs(p, set, kind, addr, size)
		if err != 0 {
			return err
		}
		return t.words(ptr+8, n)
	}
	if kind != 1 {
		return -22
	}
	var buf [272]byte
	for i, x := range p.X {
		le.PutUint64(buf[8*i:], x)
	}
	le.PutUint64(buf[256:], p.tracePC())
	le.PutUint64(buf[264:], p.NZCV)
	size = min(size, uint64(len(buf)))
	if set {
		if !t.Read(addr, buf[:size]) {
			return -14
		}
		for i := range p.X {
			p.X[i] = le.Uint64(buf[8*i:])
		}
		p.PC = le.Uint64(buf[256:])
		if p.Ptrace.Phase == 1 || p.Ptrace.Phase == 3 {
			p.PC -= 4
		}
		p.NZCV = le.Uint64(buf[264:]) & 0xf0000000
	} else if !t.Write(addr, buf[:size]) {
		return -14
	}
	return t.words(ptr+8, size)
}

func (t *task) traceInfo(p *task, size, addr uint64) int64 {
	var buf [84]byte
	arch := uint32(0xc00000b7) // AUDIT_ARCH_AARCH64
	sp, num, args, ret := p.X[31], p.X[8], [6]uint64(p.X[:6]), p.X[0]
	if p.X86 != nil {
		arch = 0xc000003e // AUDIT_ARCH_X86_64
		sp, num, args, ret = p.X86.R[4], p.X86Call, p.x86Args(), p.X86.R[0]
	}
	le.PutUint32(buf[4:], arch)
	le.PutUint64(buf[8:], p.tracePC())
	le.PutUint64(buf[16:], sp)
	n := uint64(24)
	if p.Ptrace.Stop == 0x85 || p.Ptrace.Phase == 3 {
		buf[0] = p.Ptrace.Phase
	}
	switch buf[0] {
	case 1, 3:
		le.PutUint64(buf[24:], num)
		for i, x := range args {
			le.PutUint64(buf[32+8*i:], x)
		}
		n = 80
		if buf[0] == 3 {
			n = 84
			le.PutUint32(buf[80:], p.Ptrace.SeccompData)
		}
	case 2:
		le.PutUint64(buf[24:], ret)
		if v := int64(ret); v < 0 && v >= -4095 {
			buf[32] = 1
		}
		n = 33
	}
	if !t.Write(addr, buf[:min(size, n)]) {
		return -14
	}
	return int64(n)
}
