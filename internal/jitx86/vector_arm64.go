package jitx86

import (
	"unsafe"

	"github.com/ClarkQAQ/podkit/internal/x86"
	x "golang.org/x/arch/x86/x86asm"
)

func vectorOffset(arg x.Arg) (int, bool) {
	r, ok := arg.(x.Reg)
	if !ok || r < x.X0 || r > x.X15 {
		return 0, false
	}
	return int(unsafe.Offsetof(x86.CPU{}.XMM)) + 16*int(r-x.X0), true
}

// Move both halves after checking the whole memory range. The scalar forms
// preserve, clear or replace the high half according to their source kind.
func (a *emitter) vectorMove(i *x.Inst) bool {
	dst, src := i.Args[0], i.Args[1]
	d, dx := vectorOffset(dst)
	s, sx := vectorOffset(src)
	if !dx && !sx {
		return false
	}
	switch i.Op {
	case x.MOVUPS, x.MOVUPD, x.MOVDQU, x.MOVAPS, x.MOVAPD, x.MOVDQA:
		aligned := i.Op == x.MOVAPS || i.Op == x.MOVAPD || i.Op == x.MOVDQA
		if sx {
			a.load(2, 0, s)
			a.load(3, 0, s+8)
		} else {
			m, ok := src.(x.Mem)
			if !ok || i.MemBytes != 16 || !a.address(m) {
				return false
			}
			if aligned {
				a.checkAlignment()
			}
			a.translate(128, false)
			a.load(2, 10, 0)
			a.load(3, 10, 8)
		}
		if dx {
			a.store(2, 0, d)
			a.store(3, 0, d+8)
		} else {
			m, ok := dst.(x.Mem)
			if !ok || i.MemBytes != 16 || !a.address(m) {
				return false
			}
			if aligned {
				a.checkAlignment()
			}
			a.translate(128, true)
			a.store(2, 10, 0)
			a.store(3, 10, 8)
		}
	case x.MOVQ, x.MOVD, x.MOVSD_XMM, x.MOVHPS, x.MOVHPD, x.MOVLPS, x.MOVLPD:
		high := i.Op == x.MOVHPS || i.Op == x.MOVHPD
		if sx {
			if high {
				s += 8
			}
			a.load(2, 0, s)
			if i.Op == x.MOVD {
				a.extract(2, 2, 0, 32)
			}
		} else if !a.read(2, src) {
			return false
		}
		if !dx {
			return a.write(dst, 2)
		}
		if high {
			d += 8
		}
		a.store(2, 0, d)
		if i.Op == x.MOVQ || i.Op == x.MOVD || i.Op == x.MOVSD_XMM && !sx {
			a.store(31, 0, d+8)
		}
	case x.UNPCKLPD, x.PUNPCKLQDQ, x.UNPCKHPD, x.PUNPCKHQDQ:
		if !sx || !dx {
			return false
		}
		if i.Op == x.UNPCKHPD || i.Op == x.PUNPCKHQDQ {
			a.load(2, 0, d+8)
			a.store(2, 0, d)
			s += 8
		}
		a.load(3, 0, s)
		a.store(3, 0, d+8)
	case x.PXOR, x.XORPD, x.XORPS:
		if !sx || !dx {
			return false
		}
		if d == s {
			a.store(31, 0, d)
			a.store(31, 0, d+8)
			return true
		}
		for _, off := range []int{0, 8} {
			a.load(2, 0, d+off)
			a.load(3, 0, s+off)
			a.alu(0xca000000, 4, 2, 3)
			a.store(4, 0, d+off)
		}
	default:
		return false
	}
	return true
}

// An unordered comparison goes back to the interpreter for MXCSR handling.
func (a *emitter) compareFloat(i *x.Inst) bool {
	d, ok := vectorOffset(i.Args[0])
	if !ok {
		return false
	}
	a.load(2, 0, d)
	if s, reg := vectorOffset(i.Args[1]); reg {
		a.load(3, 0, s)
	} else if !a.read(3, i.Args[1]) {
		return false
	}
	a.op(0x9e670040) // fmov d0, x2
	a.op(0x9e670061) // fmov d1, x3
	if i.Op == x.COMISD || i.Op == x.UCOMISD {
		a.op(0x1e612000)
	} else {
		a.op(0x1e212000)
	}
	a.miss = a.miss[:0]
	a.branchMiss(0x54000006) // b.vs
	a.guardExit()
	if !a.deadFlags {
		a.op(0xd53b421b)        // mrs x27,nzcv
		a.insert(27, 31, 31, 1) // SF = 0
		a.add(27, 27, 1)        // PF = 0
	}
	return true
}

func (a *emitter) checkAlignment() {
	a.extract(9, 8, 0, 4)
	ok := len(a.code)
	a.op(0xb4000009)
	a.imm(12, a.pc)
	a.finish(a.count)
	a.patch(ok, len(a.code))
}

// Legacy scalar SSE keeps the upper half of XMM intact.
func (a *emitter) scalarDouble(i *x.Inst) bool {
	dst, ok := vectorOffset(i.Args[0])
	if !ok {
		return false
	}
	src := i.Args[1]
	if i.Op == x.CVTSI2SD {
		if !a.read(2, src) {
			return false
		}
		n := i.MemBytes * 8
		if r, ok := src.(x.Reg); ok {
			_, n, _ = gpr(r)
		}
		switch n {
		case 32:
			a.op(0x1e620040)
		case 64:
			a.op(0x9e620040)
		default:
			return false
		}
	} else {
		if off, reg := vectorOffset(src); reg {
			a.load(2, 0, off)
		} else if !a.read(2, src) {
			return false
		}
		a.op(0x9e670041)
		a.op(0xfd400000 | uint32(dst/8<<10))
		switch i.Op {
		case x.ADDSD:
			a.op(0x1e612800)
		case x.SUBSD:
			a.op(0x1e613800)
		case x.MULSD:
			a.op(0x1e610800)
		}
	}
	a.op(0xfd000000 | uint32(dst/8<<10))
	return true
}
