package jitx86

import (
	"encoding/binary"
	"unsafe"

	"github.com/ClarkQAQ/podkit/internal/x86"
	x "golang.org/x/arch/x86/x86asm"
)

const (
	fpMode   = int(unsafe.Offsetof(x86.CPU{}.FCW)) + 1
	fpStatus = int(unsafe.Offsetof(x86.CPU{}.FSW))
	fpTags   = int(unsafe.Offsetof(x86.CPU{}.FTW))
	fpBase   = int(unsafe.Offsetof(x86.CPU{}.ST))
)

// X6 is a physical stack index and X7 addresses its 10-byte register.
func (a *emitter) fpAddress() {
	a.alu(0x8b000800, 7, 6, 6)
	a.alu(0x8b000400, 7, 0, 7)
	a.add(7, 7, int64(fpBase))
}

func (a *emitter) fpTop() {
	a.op(0x79400005 | uint32(fpStatus/2<<10)) // ldrh w5, [x0, #FSW]
	a.extract(6, 5, 11, 3)
}

func (a *emitter) fpReadTop() {
	a.fpTop()
	a.fpAddress()
	a.load(2, 7, 0)
	a.op(0x794010e3) // ldrh w3, [x7, #8]
}

// X2:X3 contain the significand and sign/exponent to push. A pop only
// clears the tag, leaving the old register image available to FXSAVE.
func (a *emitter) fpStack(push bool) {
	a.fpTop()
	if push {
		a.add(6, 6, -1)
		a.extract(6, 6, 0, 3)
		a.fpAddress()
		a.store(2, 7, 0)
		a.op(0x790010e3)
	}
	a.op(0x39400004 | uint32(fpTags<<10))
	a.imm(8, 1)
	a.alu(0x9ac02000, 8, 8, 6) // lsl x8, x8, x6
	if push {
		a.alu(0xaa000000, 4, 4, 8)
	} else {
		a.alu(0x8a200000, 4, 4, 8)
		a.add(6, 6, 1)
	}
	a.op(0x39000004 | uint32(fpTags<<10))
	a.insert(5, 6, 11, 3)
	a.op(0x79000005 | uint32(fpStatus/2<<10))
}

func (a *emitter) extended(i *x.Inst) bool {
	dst := i.Args[0]
	switch i.Op {
	case x.FCOMI, x.FCOMIP, x.FUCOMI, x.FUCOMIP:
		r, ok := i.Args[1].(x.Reg)
		if dst != x.F0 || !ok || r < x.F0 || r > x.F7 {
			return false
		}
		a.compareExtended(int(r - x.F0))
		if i.Op == x.FCOMIP || i.Op == x.FUCOMIP {
			a.fpStack(false)
		}
		return true
	case x.FISTP, x.FISTTP, x.FIST:
		return a.fpIntegerStore(i)
	case x.FSUBP:
		if dst != x.F1 || i.Args[1] != x.F0 {
			return false
		}
		a.fpSubtractPop()
		return true
	case x.FADD:
		if dst != x.F0 || i.Args[1] != x.F0 {
			return false
		}
		a.fpDouble()
		return true
	case x.FLDCW:
		if !a.read(2, dst) {
			return false
		}
		a.op(0x79000002 | uint32((fpMode-1)/2<<10))
		return true
	case x.FNSTCW:
		a.op(0x79400002 | uint32((fpMode-1)/2<<10))
		return a.write(dst, 2)
	case x.FXCH:
		r, ok := dst.(x.Reg)
		if !ok || r < x.F0 || r > x.F7 {
			return false
		}
		a.fpReadTop()
		a.alu(0xaa000000, 8, 31, 7)
		a.add(6, 6, int64(r-x.F0))
		a.extract(6, 6, 0, 3)
		a.fpAddress()
		a.load(4, 7, 0)
		a.op(0x794010e5)
		a.store(2, 7, 0)
		a.op(0x790010e3)
		a.store(4, 8, 0)
		a.op(0x79001105)
		return true
	case x.FLD1, x.FLDZ:
		if i.Op == x.FLD1 {
			a.imm(2, 1<<63)
			a.imm(3, 16383)
		} else {
			a.imm(2, 0)
			a.imm(3, 0)
		}
		a.fpStack(true)
		return true
	case x.FMULP:
		if dst != x.F1 || i.Args[1] != x.F0 {
			return false
		}
		a.fpMultiply(true, false)
		return true
	case x.FILD:
		if !a.read(2, dst) {
			return false
		}
		n := i.MemBytes * 8
		if n != 16 && n != 32 && n != 64 {
			return false
		}
		if n < 64 {
			a.op(0x93400042 | uint32(n-1)<<10)
		} // sign extend
		a.extract(3, 2, 63, 1)
		a.op(0xf100005f)           // cmp x2, #0
		a.alu(0xda805400, 2, 2, 2) // cneg x2, x2, mi
		a.op(0xdac01044)           // clz x4, x2
		a.alu(0x9ac02000, 2, 2, 4)
		a.imm(5, 16383+63)
		a.alu(0xcb000000, 5, 5, 4)
		a.insert(5, 3, 15, 1)
		a.alu(0x9a801000, 3, 5, 31) // csel x3, x5, xzr, ne
		a.fpStack(true)
		return true
	}
	if reg, ok := dst.(x.Reg); ok && reg >= x.F1 && reg <= x.F7 && (i.Op == x.FSTP || i.Op == x.FST) {
		a.fpReadTop()
		a.add(6, 6, int64(reg-x.F0))
		a.extract(6, 6, 0, 3)
		a.fpAddress()
		a.store(2, 7, 0)
		a.op(0x790010e3)
		a.op(0x39400004 | uint32(fpTags<<10))
		a.imm(8, 1)
		a.alu(0x9ac02000, 8, 8, 6)
		a.alu(0xaa000000, 4, 4, 8)
		a.op(0x39000004 | uint32(fpTags<<10))
		if i.Op == x.FSTP {
			a.fpStack(false)
		}
		return true
	}
	if dst == x.F0 {
		if i.Op == x.FLD {
			a.fpReadTop()
			a.fpStack(true)
			return true
		}
		if i.Op == x.FSTP {
			a.fpStack(false)
			return true
		}
		return false
	}
	mem, ok := dst.(x.Mem)
	if !ok || !a.address(mem) {
		return false
	}
	n := i.MemBytes
	if n == 0 {
		n = 10
	}
	store := i.Op == x.FST || i.Op == x.FSTP
	if n != 10 && n != 8 && (n != 4 || store) {
		return false
	}
	a.translate(n*8, store)
	a.miss = a.miss[:0]
	if store {
		a.fpReadTop()
		if n == 10 {
			a.store(2, 10, 0)
			a.op(0x79001143) // strh w3, [x10, #8]
		} else {
			a.fpStore64()
		}
		if i.Op == x.FSTP {
			a.fpStack(false)
		}
		return true
	}
	if n == 10 {
		a.load(2, 10, 0)
		a.op(0x79401143)
	} else {
		fraction, exp := 52, 11
		if n == 4 {
			fraction, exp = 23, 8
			a.op(0xb9400142)
		} else {
			a.load(2, 10, 0)
		}
		a.extract(3, 2, fraction, exp)
		a.add(3, 3, -1)
		a.op(0xf100007f | uint32((1<<exp)-3)<<10)
		a.branchMiss(0x54000008) // special value or subnormal
		a.guardExit()
		a.add(3, 3, 16385-(1<<(exp-1)))
		a.extract(4, 2, n*8-1, 1)
		a.insert(3, 4, 15, 1)
		a.alu(0xaa000000|uint32(63-fraction)<<10, 2, 31, 2)
		a.imm(4, 1<<63)
		a.alu(0xaa000000, 2, 2, 4)
	}
	if i.Op == x.FMUL {
		a.fpMultiply(false, n == 4 || n == 8)
	} else {
		a.fpStack(true)
	}
	return true
}

func (a *emitter) fpStore64() {
	a.extract(4, 3, 0, 15)
	a.imm(11, 15361)
	a.alu(0xcb000000, 4, 4, 11)
	a.op(0xf100009f | 2045<<10) // range of normal binary64 exponents minus one
	a.branchMiss(0x54000008)
	a.op(0xf100005f)
	a.branchMiss(0x54000005) // no explicit integer bit
	a.guardExit()
	a.extract(5, 3, 15, 1)
	a.insert(4, 5, 11, 1)
	a.extract(6, 2, 11, 53)
	a.alu(0x8b000000|52<<10, 4, 6, 4)
	// Add the low retained bit to the discarded part before testing the
	// midpoint. An increment can carry into the exponent.
	a.extract(5, 2, 0, 11)
	a.extract(6, 2, 11, 1)
	a.alu(0x8b000000, 5, 5, 6)
	a.op(0xf10000bf | 1024<<10)
	a.alu(0x9a809400, 4, 4, 4) // cinc x4, x4, hi
	a.store(4, 10, 0)
}

// Keep the complete 128-bit product for round-to-nearest-even. Special
// values, other precision modes and exponent boundaries use the interpreter.
func (a *emitter) fpMultiply(pop, normalSource bool) {
	a.miss = a.miss[:0]
	a.op(0x39400006 | uint32(fpMode<<10))
	a.extract(6, 6, 0, 4)
	a.op(0xf10000df | 3<<10)
	a.branchMiss(0x54000001)
	if pop {
		a.fpReadTop()
		a.add(6, 6, 1)
		a.extract(6, 6, 0, 3)
	} else {
		a.fpTop()
	}
	a.fpAddress()
	a.load(4, 7, 0)
	a.op(0x794010e5) // ldrh w5, [x7, #8]
	a.alu(0xca000000, 6, 3, 5)
	a.extract(6, 6, 15, 1)
	zero := 0
	if normalSource {
		// The memory operand is finite and normal. Multiplying a signed
		// zero only changes its sign, including when the sign was negative.
		nonzero := len(a.code)
		a.op(0xb5000004)
		a.extract(8, 5, 0, 15)
		a.branchMiss(0xb5000008)
		a.alu(0xaa003c00, 8, 31, 6)
		a.op(0x790010e8)
		zero = len(a.code)
		a.op(0x14000000)
		a.patch(nonzero, len(a.code))
	}
	a.imm(11, 0x7ffd)
	for _, r := range []int{3, 5} {
		a.extract(r, r, 0, 15)
		a.add(r, r, -1)
		a.alu(0xeb000000, 31, r, 11)
		a.branchMiss(0x54000008)
	}
	a.alu(0xea000000, 31, 2, 4)
	a.branchMiss(0x54000005)
	a.alu(0x8b000000, 8, 3, 5)
	a.imm(11, 16380)
	a.alu(0xcb000000, 8, 8, 11) // e1 + e2 - 16382
	a.add(11, 8, -2)
	a.imm(3, 32763)
	a.alu(0xeb000000, 31, 11, 3)
	a.branchMiss(0x54000008)
	a.guardExit()
	a.alu(0x9bc07c00, 9, 2, 4)
	a.alu(0x9b007c00, 10, 2, 4)
	a.op(0xf100013f) // cmp x9, #0
	normal := len(a.code)
	a.op(0x54000004)
	a.op(0x93cafd29) // extr x9, x9, x10, #63
	a.alu(0x8b000000, 10, 10, 10)
	a.add(8, 8, -1)
	a.patch(normal, len(a.code))
	// C = lo + (2^63-1) + odd(hi) overflows. Use the second carry for
	// the rare case where rounding must renormalize the significand.
	a.extract(3, 9, 0, 1)
	a.op(0xf100007f | 1<<10)
	a.imm(4, 1<<63)
	a.add(5, 4, -1)
	a.alu(0xba000000, 31, 10, 5)
	a.alu(0xba000000, 9, 9, 31)
	a.alu(0x9a802000, 9, 4, 9)
	a.alu(0x9a000000, 8, 8, 31)
	a.insert(8, 6, 15, 1)
	a.store(9, 7, 0)
	a.op(0x790010e8)
	if pop {
		a.fpStack(false)
	}
	if zero != 0 {
		binary.LittleEndian.PutUint32(a.code[zero:], 0x14000000|uint32((len(a.code)-zero)/4))
	}
}

// Doubling a normalized extended value changes only its exponent.
func (a *emitter) fpDouble() {
	a.miss = a.miss[:0]
	a.op(0x39400006 | uint32(fpMode<<10))
	a.extract(6, 6, 0, 2)
	a.op(0xf10000df | 3<<10)
	a.branchMiss(0x54000001)
	a.fpReadTop()
	a.extract(6, 3, 0, 15)
	a.add(6, 6, -1)
	a.imm(8, 0x7ffd)
	a.alu(0xeb000000, 31, 6, 8)
	a.branchMiss(0x54000002)
	a.op(0xf100005f)
	a.branchMiss(0x54000005)
	a.guardExit()
	a.add(3, 3, 1)
	a.op(0x790010e3)
}

// Order normalized x87 values lexicographically. Complement negative keys
// so the two comparisons use all 64 mantissa bits, including near ties.
func (a *emitter) compareExtended(index int) {
	a.miss = a.miss[:0]
	a.fpReadTop()
	a.add(6, 6, int64(index))
	a.extract(6, 6, 0, 3)
	a.fpAddress()
	a.load(4, 7, 0)
	a.op(0x794010e5)
	a.imm(8, 0x7fff)
	a.imm(9, 1<<63)
	for _, m := range []int{2, 4} {
		e := m + 1
		a.extract(6, e, 0, 15)
		a.alu(0xeb000000, 31, 6, 8)
		a.branchMiss(0x54000002)
		normal := len(a.code)
		a.op(0xb5000006) // nonzero exponent
		a.branchMiss(0xb5000000 | uint32(m))
		a.imm(e, 0) // both signed zeros compare equal
		zero := len(a.code)
		a.op(0xb4000006)
		a.patch(normal, len(a.code))
		a.alu(0xeb000000, 31, m, 9)
		a.branchMiss(0x54000003)
		a.op(0x93400000 | uint32(15<<16|15<<10|e<<5|6)) // sbfx x6,exp,#15,#1
		a.alu(0xca000000, e, e, 6)
		a.alu(0xca000000, m, m, 6)
		a.patch(zero, len(a.code))
		a.alu(0xca000000, e, e, 9)
	}
	a.guardExit()
	a.alu(0xeb000000, 31, 3, 5)
	a.op(0x54000041) // b.ne +8
	a.alu(0xeb000000, 31, 2, 4)
	a.op(0xd53b421b)
	a.insert(27, 31, 31, 1)
	a.insert(27, 31, 28, 1)
	a.add(27, 27, 1)
}

// The integer part of a finite x87 value is a shifted 64-bit significand.
// Leave non-truncating modes and possible overflow to the interpreter.
func (a *emitter) fpIntegerStore(i *x.Inst) bool {
	mem, ok := i.Args[0].(x.Mem)
	n := 8 * i.MemBytes
	if !ok || (n != 16 && n != 32 && n != 64) || !a.address(mem) {
		return false
	}
	a.translate(n, true)
	if i.Op != x.FISTTP {
		a.op(0x39400006 | uint32(fpMode<<10))
		a.extract(6, 6, 2, 2)
		a.op(0xf1000cdf)
		a.branchMiss(0x54000001)
	}
	a.fpReadTop()
	a.extract(4, 3, 0, 15)
	a.imm(5, uint64(16383+n-1))
	a.alu(0xeb000000, 31, 4, 5)
	a.branchMiss(0x54000002)
	a.guardExit()
	a.imm(5, 16383+63)
	a.alu(0xcb000000, 5, 5, 4)
	a.alu(0x9ac02400, 2, 2, 5)  // lsrv
	a.op(0xf10100bf)            // cmp x5,#64
	a.alu(0x9a803000, 2, 2, 31) // csel x2,x2,xzr,lo
	a.op(0xf140207f)            // cmp x3,#0x8000
	a.alu(0xda803400, 2, 2, 2)  // cneg x2,x2,hs
	op := uint32(0xf9000000)
	if n == 32 {
		op = 0xb9000000
	} else if n == 16 {
		op = 0x79000000
	}
	a.op(op | 10<<5 | 2)
	if i.Op != x.FIST {
		a.fpStack(false)
	}
	return true
}

// Equal signed exponents allow exact subtraction without an alignment
// shift. Normalize the difference, with exact cancellation producing +0.
func (a *emitter) fpSubtractPop() {
	a.miss = a.miss[:0]
	a.op(0x39400006 | uint32(fpMode<<10))
	a.extract(6, 6, 0, 4)
	a.op(0xf1000cdf)
	a.branchMiss(0x54000001)
	a.fpReadTop()
	a.add(6, 6, 1)
	a.extract(6, 6, 0, 3)
	a.fpAddress()
	a.load(4, 7, 0)
	a.op(0x794010e5)
	a.alu(0xeb000000, 31, 3, 5)
	a.branchMiss(0x54000001)
	a.alu(0xea000000, 31, 2, 4)
	a.branchMiss(0x54000005)
	a.extract(8, 3, 0, 15)
	a.add(8, 8, -64)
	a.imm(9, 32767-64)
	a.alu(0xeb000000, 31, 8, 9)
	a.branchMiss(0x54000002)
	a.guardExit()
	a.alu(0xeb000000, 2, 4, 2)
	a.alu(0xda802400, 2, 2, 2) // cneg x2,x2,lo
	a.op(0x9a9f27e6)           // cset x6,lo
	a.alu(0xca003c00, 3, 3, 6)
	a.op(0xdac01044) // clz x4,x2
	a.alu(0xcb000000, 3, 3, 4)
	a.alu(0x9ac02000, 2, 2, 4)
	a.alu(0x9a801000, 3, 3, 31) // zero flag from subtraction
	a.store(2, 7, 0)
	a.op(0x790010e3)
	a.fpStack(false)
}
