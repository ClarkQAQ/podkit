package jitx86

import (
	"math/bits"

	x "golang.org/x/arch/x86/x86asm"
)

func (a *emitter) bitTest(i *x.Inst) bool {
	dst, index := i.Args[0], i.Args[1]
	n := i.MemBytes * 8
	if r, ok := dst.(x.Reg); ok {
		_, n, _ = gpr(r)
	}
	if n != 16 && n != 32 && n != 64 || !a.read(2, dst) {
		return false
	}
	if k, ok := index.(x.Imm); ok {
		a.extract(3, 2, int(k)&(n-1), 1)
	} else {
		// Memory operands with a register index also offset the address.
		if i.MemBytes != 0 || !a.read(3, index) {
			return false
		}
		if n == 16 {
			a.extract(3, 3, 0, 4)
		}
		op := uint32(0x1ac02400) // LSRV
		if n == 64 {
			op |= 1 << 31
		}
		a.alu(op, 3, 2, 3)
	}
	if !a.deadFlags {

		a.setCarry(3)

	}
	return true
}

func (a *emitter) shift(i *x.Inst) bool {
	dst := i.Args[0]
	imm, fixed := i.Args[1].(x.Imm)
	n := i.MemBytes * 8
	if r, ok := dst.(x.Reg); ok {
		_, n, _ = gpr(r)
	}
	if n == 0 || !a.read(2, dst) {
		return false
	}
	countBits := 5
	if n == 64 {
		countBits = 6
	}
	k := int(imm) & (1<<countBits - 1)
	if fixed && k == 0 {
		return a.write(dst, 2)
	}
	_, mem := dst.(x.Mem)
	if mem {
		a.translate(n, true)
	}
	if i.Op == x.SAR && n < 64 {
		a.op(0x93400042 | uint32(n-1)<<10) // sign extend the input
	}
	if fixed && k < n {
		carry := k - 1
		switch i.Op {
		case x.SHL:
			carry = n - k
			a.op(0xd3400044 | uint32((64-k)<<16|(n-k-1)<<10))
		case x.SHR:
			a.extract(4, 2, k, n-k)
		case x.SAR:
			a.op(0x93400044 | uint32(k<<16|(n-1)<<10))
		}
		if !a.deadFlags {
			a.extract(6, 2, carry, 1)
		}
	} else {
		if fixed {
			a.imm(3, uint64(k))
		} else {
			if i.Args[1] != x.CL {
				return false
			}
			a.extract(3, 20, 0, countBits) // guest RCX
		}
		op := uint32(0x9ac02000) // LSLV, LSRV, ASRV
		if i.Op == x.SHR {
			op |= 0x400
		} else if i.Op == x.SAR {
			op |= 0x800
		}
		a.alu(op, 4, 2, 3)
		if !a.deadFlags {
			a.add(6, 3, -1)
			a.alu(op, 6, 2, 6)
			if i.Op == x.SHL {
				a.extract(6, 6, n-1, 1)
			}
		}
	}
	if !a.deadFlags {
		skip := len(a.code)
		if !fixed {
			a.op(0xb4000003) // a zero CL count preserves every flag
		}

		a.setCarry(6)
		if !fixed || k == 1 {
			keep := len(a.code)
			if !fixed {
				a.add(6, 3, -1)
				a.op(0xb5000006)
			}
			a.alu(0xca000000, 6, 2, 4)
			a.extract(6, 6, n-1, 1)
			a.insert(27, 6, 28, 1)
			if !fixed {
				a.patch(keep+4, len(a.code))
			}
		}
		if n == 64 {
			a.alu(0xea000000, 31, 4, 4)
		} else {
			a.alu(0x2a000000|uint32(32-n)<<10, 6, 31, 4)
			a.alu(0x6a000000, 31, 6, 6)
		}
		a.op(0xd53b4206)
		a.extract(7, 6, 30, 2)
		a.insert(27, 7, 30, 2)
		a.insert(27, 4, 0, 8)
		if !fixed {
			a.patch(skip, len(a.code))
		}
	}
	if mem {
		a.op(0x39000144 | uint32(bits.TrailingZeros(uint(n/8)))<<30)
		return true
	}
	return a.write(dst, 4)
}

func (a *emitter) setCarry(src int) {
	a.alu(0xaa200000, 5, 31, src)
	a.insert(27, 5, 29, 1)
}

func (a *emitter) multiply(i *x.Inst) bool {
	dst, left, right := i.Args[0], i.Args[0], i.Args[1]
	if i.Args[2] != nil {
		left, right = i.Args[1], i.Args[2]
	}
	r, ok := dst.(x.Reg)
	_, n, _ := gpr(r)
	if !ok || n < 32 || right == nil || !a.read(2, left) || !a.read(3, right) {
		return false
	}
	if n == 32 {
		a.op(0x9b237c44)
	} else {
		a.op(0x9b037c44)
	}
	if !a.deadFlags {
		if n == 32 {
			a.op(0x93407c86)
			a.alu(0xeb000000, 31, 6, 4)
		} else {
			a.op(0x9b437c46)
			a.alu(0xeb80fc00, 31, 6, 4)
		}
		a.op(0x9a9f07e6)

		a.setCarry(6)
		a.insert(27, 6, 28, 1)

	}
	return a.write(dst, 4)
}

func (a *emitter) rotate(i *x.Inst) bool {
	dst, reg := i.Args[0].(x.Reg)
	k, fixed := i.Args[1].(x.Imm)
	_, n, _ := gpr(dst)
	if !reg || !fixed || n < 32 || !a.read(2, dst) {
		return false
	}
	shift := int(k) & (n - 1)
	if shift == 0 {
		return a.write(dst, 2)
	}
	right := shift
	if i.Op == x.ROL {
		right = n - shift
	}
	op := uint32(0x13820044)
	if n == 64 {
		op = 0x93c20044
	}
	a.op(op | uint32(right)<<10)
	if !a.deadFlags {
		if i.Op == x.ROL {
			a.setCarry(4)
		} else {
			a.extract(6, 4, n-1, 1)
			a.setCarry(6)
		}
		if shift == 1 {
			a.extract(6, 4, n-1, 1)
			if i.Op == x.ROL {
				a.alu(0xca000000, 6, 6, 4)
			} else {
				a.alu(0xca400000|uint32(n-2)<<10, 6, 6, 4)
			}
			a.insert(27, 6, 28, 1)
		}
	}
	return a.write(dst, 4)
}

// REP and address/segment overrides use the restartable interpreter path.
func (a *emitter) moveByte(i *x.Inst) bool {
	if i.Len != 1 {
		return false
	}
	a.load(8, 0, 48)
	a.translate(8, false)
	a.op(0x39400142) // ldrb w2, [x10]
	a.load(8, 0, 56)
	a.translate(8, true)
	a.op(0x39000142)
	a.load(3, 0, flags)
	a.extract(3, 3, 10, 1)
	a.imm(4, 1)
	a.alu(0xcb000400, 4, 4, 3) // 1 - 2*DF
	a.alu(0x8b000000, 25, 25, 4)
	a.alu(0x8b000000, 26, 26, 4)
	return true
}

func (a *emitter) doubleShift(i *x.Inst) bool {
	dst, reg := i.Args[0].(x.Reg)
	k, fixed := i.Args[2].(x.Imm)
	_, n, _ := gpr(dst)
	if !reg || !fixed || n < 32 || !a.read(2, dst) || !a.read(3, i.Args[1]) {
		return false
	}
	shift := int(k) & (n - 1)
	if shift == 0 {
		return a.write(dst, 2)
	}
	op := uint32(0x13800000)
	if n == 64 {
		op = 0x93c00000
	}
	carry := shift - 1
	if i.Op == x.SHLD {
		carry = n - shift
		a.alu(op|uint32(carry<<10), 4, 2, 3)
	} else {
		a.alu(op|uint32(shift<<10), 4, 3, 2)
	}
	if !a.deadFlags {
		a.extract(6, 2, carry, 1)
		a.setCarry(6)
		if shift == 1 {
			a.alu(0xca000000, 6, 2, 4)
			a.extract(6, 6, n-1, 1)
			a.insert(27, 6, 28, 1)
		}
		test := uint32(0xea000000)
		if n == 32 {
			test = 0x6a000000
		}
		a.alu(test, 31, 4, 4)
		a.op(0xd53b4206)
		a.extract(7, 6, 30, 2)
		a.insert(27, 7, 30, 2)
		a.insert(27, 4, 0, 8)
	}
	return a.write(dst, 4)
}

// Both outcomes of CMPXCHG issue a write. Validate both permissions
// before changing the accumulator or flags, including on a failed match.
func (a *emitter) compareExchange(i *x.Inst) bool {
	n := i.MemBytes * 8
	if a.concurrent || n != 32 && n != 64 || !a.read(3, i.Args[0]) {
		return false
	}
	a.translate(n, true)
	if !a.read(9, i.Args[1]) {
		return false
	}
	a.alu(0xaa000000, 2, 31, 19)
	if n == 64 {
		a.alu(0xeb000000, 4, 2, 3)
	} else {
		a.alu(0x6b000000, 4, 2, 3)
	}
	a.setFlags(2, 3, true, false, false)
	a.alu(0x9a800000, 9, 9, 3)
	a.alu(0x9a800000, 19, 19, 3)
	if n == 64 {
		a.store(9, 10, 0)
	} else {
		a.op(0xb9000149)
	}
	a.nzcv = x.CMP
	return true
}

// REP retires once per element (once for an empty string). Keep the entire
// operation within the remaining budget and both translations. Otherwise
// the interpreter can retire a prefix and report the exact faulting address.
func (a *emitter) repeat(i *x.Inst) bool {
	if a.concurrent || i.Len != 2 || i.Prefix[0]&0xff != 0xf3 || i.AddrSize != 64 {
		return false
	}
	move := i.Op == x.MOVSB
	shift := 0
	if i.Op == x.STOSD {
		shift = 2
	}
	empty := len(a.code)
	a.op(0xb4000014) // cbz x20, done
	a.miss = a.miss[:0]
	a.load(3, 0, flags)
	a.extract(3, 3, 10, 1)
	a.branchMiss(0xb5000003)
	a.add(3, 17, int64(a.count))
	a.alu(0xcb000000, 3, 31, 3)
	a.alu(0xeb000000, 31, 20, 3)
	a.branchMiss(0x54000008)
	a.imm(5, 4096)
	check := func(reg int) {
		a.extract(3, reg, 0, 12)
		a.alu(0x8b000000|uint32(shift<<10), 3, 3, 20)
		a.alu(0xeb000000, 31, 3, 5)
		a.branchMiss(0x54000008)
	}
	if move {
		check(25)
	}
	check(26)
	a.guardExit()
	if move {
		a.load(8, 0, 48)
		a.translate(8, false)
		a.alu(0xaa000000, 3, 31, 10)
	}
	a.load(8, 0, 56)
	a.translate(8<<shift, true)
	a.alu(0xaa000000, 2, 31, 20)
	if move {
		// Read in program order even for overlapping ranges or aliased pages.
		loop := len(a.code)
		a.op(0x38401464)
		a.op(0x38001544)
		a.op(0xf1000442)
		a.op(0x54000001 | uint32((loop-len(a.code))/4&0x7ffff)<<5)
		a.alu(0x8b000000, 25, 25, 20)
	} else {
		if shift == 0 {
			a.op(0x4e010e60)
		} else {
			a.op(0x4e040e60)
		}
		loop := len(a.code)
		a.op(0xf100005f | uint32(16>>shift)<<10)
		tail := len(a.code)
		a.op(0x54000003)
		a.op(0x3c810540) // str q0,[x10],#16
		a.add(2, 2, -int64(16>>shift))
		a.op(0x14000000 | uint32((loop-len(a.code))/4)&0x3ffffff)
		a.patch(tail, len(a.code))
		a.op(0xb4000082)
		if shift == 0 {
			a.op(0x38001553)
		} else {
			a.op(0xb8004553)
		}
		a.op(0xf1000442)
		a.op(0x54ffffc1)
	}
	a.alu(0x8b000000|uint32(shift<<10), 26, 26, 20)
	a.alu(0x8b000000, 17, 17, 20)
	a.add(17, 17, -1)
	a.imm(20, 0)
	a.patch(empty, len(a.code))
	a.link(a.next, a.count+1)
	a.imm(12, a.next)
	return true
}
