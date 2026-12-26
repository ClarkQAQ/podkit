package linux

import "github.com/ClarkQAQ/podkit/internal/x86"

const (
	fpXStateMagic1   = 0x46505853
	fpXStateMagic2   = 0x46505845
	signalXStateSize = x86.XStateSize + 4
)

// sigcontext register order in the x86-64 rt_sigframe.
var signalGPR = [...]int{8, 9, 10, 11, 12, 13, 14, 15, 7, 6, 5, 3, 2, 0, 1, 4}

func (t *task) deliverX86(sig int, info signalInfo, a [4]uint64, sp uint64) {
	c := t.X86
	c.RIP = t.PC
	base, size := t.AltStack[0], t.AltStack[2]
	onAlt := sp > base && sp-base <= size
	// Preserve the SysV red zone on the interrupted stack.
	if sp == c.R[4] {
		sp -= 128
	}
	const infoOffset = 8 + 304
	fp := (sp - signalXStateSize) &^ 63
	frame := (fp-infoOffset-128)&^15 - 8
	if a[1]&0x4000000 == 0 || frame >= sp || onAlt && frame <= base {
		t.exit(139, 11, nil)
		return
	}
	var data [infoOffset + 128 + signalXStateSize + 16]byte
	b := data[:fp+signalXStateSize-frame]
	le.PutUint64(b, a[2])
	uc := b[8:]
	le.PutUint64(uc, 7) // UC_FP_XSTATE | UC_SIGCONTEXT_SS | UC_STRICT_RESTORE_SS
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
	state := b[fp-frame:]
	c.SaveXState(state)
	// Linux _fpx_sw_bytes advertises the non-compacted XSAVE layout.
	le.PutUint32(state[464:], fpXStateMagic1)
	le.PutUint32(state[468:], signalXStateSize)
	le.PutUint64(state[472:], x86.XStateMask)
	le.PutUint32(state[480:], x86.XStateSize)
	le.PutUint32(state[x86.XStateSize:], fpXStateMagic2)
	// The interrupted thread may have disabled its own signal stack.
	t.UseKeyRights(0)
	if !t.Write(frame, b) {
		t.exit(139, 11, nil)
		return
	}
	c.ResetXState(initialPKRU)
	t.UseKeyRights(c.PKRU)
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
	if !t.restoreSignalXState(le.Uint64(uc[224:])) {
		t.exit(139, 11, nil)
		return resume
	}
	t.UseKeyRights(c.PKRU)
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

func (t *task) restoreSignalXState(fp uint64) bool {
	c := t.X86
	if fp == 0 {
		c.ResetXState(initialPKRU)
		return true
	}
	var b [signalXStateSize]byte
	if fp&15 != 0 || !t.Read(fp, b[:512]) {
		return false
	}
	n := le.Uint32(b[480:])
	if le.Uint32(b[464:]) == fpXStateMagic1 && n >= 576 && n <= x86.XStateSize && n <= le.Uint32(b[468:]) {
		if !t.Read(fp+uint64(n), b[n:n+4]) {
			return false
		}
		if le.Uint32(b[n:]) == fpXStateMagic2 {
			if fp&63 != 0 || !t.Read(fp+512, b[512:n]) {
				return false
			}
			// The kernel initializes components omitted by the handler.
			c.ResetXState(0)
			return c.RestoreXState(b[:], le.Uint64(b[472:])&x86.XStateMask)
		}
	}
	// A frame copied by a legacy application carries only FXSAVE state.
	c.PKRU = 0
	return c.RestoreFX(b[:])
}
