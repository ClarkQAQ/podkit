package linux

// sigcontext register order in the x86-64 rt_sigframe.
var signalGPR = [...]int{8, 9, 10, 11, 12, 13, 14, 15, 7, 6, 5, 3, 2, 0, 1, 4}

func (t *task) deliverX86(sig int, info signalInfo, a [4]uint64, sp uint64) {
	c := t.X86
	c.RIP = t.PC
	// Preserve the SysV red zone on the interrupted stack.
	if sp == c.R[4] {
		sp -= 128
	}
	const infoOffset = 8 + 304
	fp := (sp - 512) &^ 63
	frame := (fp-infoOffset-128)&^15 - 8
	var data [infoOffset + 128 + 512 + 16]byte
	b := data[:fp+512-frame]
	le.PutUint64(b, a[2])
	uc := b[8:]
	le.PutUint64(uc, 6) // UC_SIGCONTEXT_SS | UC_STRICT_RESTORE_SS
	for i, v := range t.AltStack {
		le.PutUint64(uc[16+i*8:], v)
	}
	for i, r := range signalGPR {
		le.PutUint64(uc[40+i*8:], c.R[r])
	}
	le.PutUint64(uc[168:], c.RIP)
	le.PutUint64(uc[176:], c.RFLAGS)
	le.PutUint64(uc[184:], 0x002b000000000033)
	le.PutUint64(uc[208:], t.Mask)
	if sig == 11 {
		le.PutUint64(uc[216:], t.Fault)
	}
	le.PutUint64(uc[224:], fp)
	le.PutUint64(uc[296:], t.Mask)
	info.encode(sig, b[infoOffset:])
	c.SaveFX(b[fp-frame:])
	if a[1]&0x4000000 == 0 || !t.Write(frame, b) {
		t.exit(139, 11, nil)
		return
	}
	c.R[0], c.R[7], c.R[6], c.R[2] = 0, uint64(sig), frame+infoOffset, frame+8
	c.R[4], c.RIP = frame, a[0]
	c.RFLAGS &^= 0x40500
	t.syncX86()
}

func (t *task) sigreturnX86() int64 {
	c := t.X86
	var uc [304]byte
	if !t.Read(c.R[4], uc[:]) {
		t.exit(139, 11, nil)
		return resume
	}
	if fp := le.Uint64(uc[224:]); fp != 0 {
		var state [512]byte
		if !t.Read(fp, state[:]) || !c.RestoreFX(state[:]) {
			t.exit(139, 11, nil)
			return resume
		}
	}
	for i, r := range signalGPR {
		c.R[r] = le.Uint64(uc[40+i*8:])
	}
	for i := range t.AltStack {
		t.AltStack[i] = le.Uint64(uc[16+i*8:])
	}
	t.Mask = le.Uint64(uc[296:]) &^ unmaskable
	c.RIP = le.Uint64(uc[168:])
	const mutable = 0x50dd5
	c.RFLAGS = c.RFLAGS&^mutable | le.Uint64(uc[176:])&mutable
	t.syncX86()
	return resume
}
