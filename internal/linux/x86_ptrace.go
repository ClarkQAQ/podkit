package linux

// A traced SYSCALL has already overwritten RCX and R11. Save both
// instruction boundaries, since prefixes can make its length exceed two.
type x86TraceCall struct {
	PC, Next uint64
}

func (t *task) resumeTracedX86() bool {
	call := t.X86Trace
	t.X86Trace = nil
	if t.PC != call.PC {
		// A signal handler interrupted a blocked syscall.
		if t.Ptrace != nil {
			t.Ptrace.Pending, t.Ptrace.Recheck = false, false
		}
		return false
	}
	t.X86.RIP = call.Next
	t.syncX86()
	t.callX86(call.PC, call)
	return true
}

// Linux x86-64 user_regs_struct order, expressed as ModRM register indices.
var traceGPR = [...]int{15, 14, 13, 12, 5, 3, 11, 10, 9, 8, 0, 1, 2, 6, 7}
var traceSelectors = [...]int{17, 20, 23, 24, 25, 26}

type x86UserRegs [27]uint64

func (p *task) x86UserRegs() x86UserRegs {
	c := p.X86
	var regs x86UserRegs
	for i, r := range traceGPR {
		regs[i] = c.R[r]
	}
	regs[15], regs[16] = p.X86Call, p.tracePC()
	regs[18], regs[19] = c.RFLAGS, c.R[4]
	regs[21], regs[22] = c.FS, c.GS
	for i, r := range traceSelectors {
		regs[r] = uint64(p.Ptrace.Segments[i])
	}
	if regs[17] == 0 {
		regs[17], regs[20] = 0x33, 0x2b
	}
	return regs
}

func (p *task) setX86UserRegs(regs x86UserRegs) int64 {
	if regs[21] >= 1<<47 || regs[22] >= 1<<47 {
		return -5
	}
	var selectors [6]uint16
	for i, r := range traceSelectors {
		sel := uint16(regs[r])
		if sel&3 != 3 && (i < 2 || sel != 0) {
			return -5
		}
		selectors[i] = sel
	}
	p.Ptrace.Segments = selectors
	c := p.X86
	for i, r := range traceGPR {
		c.R[r] = regs[i]
	}
	p.X86Call = regs[15]
	if p.X86Trace != nil {
		p.X86Trace.Next = regs[16]
	} else {
		c.RIP = regs[16]
	}
	const mutable = 0x54dd5
	c.RFLAGS = c.RFLAGS&^mutable | regs[18]&mutable
	c.R[4], c.FS, c.GS = regs[19], regs[21], regs[22]
	p.syncX86()
	return 0
}

func (t *task) ptraceX86(p *task, req, addr, data uint64) int64 {
	switch req {
	case 3, 6: // PEEKUSER, POKEUSER
		regs := p.x86UserRegs()
		if addr%8 != 0 || addr/8 >= uint64(len(regs)) {
			return -5
		}
		if req == 3 {
			return t.words(data, regs[addr/8])
		}
		regs[addr/8] = data
		return p.setX86UserRegs(regs)
	case 12, 13, 14, 15: // GETREGS, SETREGS, GETFPREGS, SETFPREGS
		kind := uint64(1)
		if req >= 14 {
			kind = 2
		}
		_, err := t.traceX86Regs(p, req&1 != 0, kind, data, 512)
		return err
	}
	return -95
}

func (t *task) traceX86Regs(p *task, set bool, kind, addr, size uint64) (uint64, int64) {
	var buf [512]byte
	switch kind {
	case 1: // NT_PRSTATUS
		regs := p.x86UserRegs()
		size = min(size, uint64(len(regs))*8)
		for i, x := range regs {
			le.PutUint64(buf[i*8:], x)
		}
	case 2: // NT_FPREGSET
		p.X86.SaveFX(buf[:])
		size = min(size, uint64(len(buf)))
	default:
		return 0, -22
	}
	if !set {
		return size, t.copyout(addr, buf[:size])
	}
	if !t.Read(addr, buf[:size]) {
		return 0, -14
	}
	if kind == 1 {
		var regs x86UserRegs
		for i := range regs {
			regs[i] = le.Uint64(buf[i*8:])
		}
		return size, p.setX86UserRegs(regs)
	}
	if !p.X86.RestoreFX(buf[:]) {
		return 0, -22
	}
	return size, 0
}
