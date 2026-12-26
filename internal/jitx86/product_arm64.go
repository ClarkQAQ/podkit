package jitx86

import x "golang.org/x/arch/x86/x86asm"

// X19 and X21 hold RAX and RDX. Capture the source first: it can alias
// either output, or its memory address can depend on both registers.
func (a *emitter) product(i *x.Inst) bool {
	switch i.Op {
	case x.CDQE:
		a.op(0x93407e73) // sxtw x19, w19
		return true
	case x.BSF:
		if !a.read(3, i.Args[1]) {
			return false
		}
		if !a.deadFlags {
			a.op(0xf100007f) // cmp x3, #0
			a.op(0x9a9f17e6) // cset x6, eq

			a.insert(27, 6, 30, 1)

		}
		skip := len(a.code)
		a.op(0xb4000003) // cbz x3, skip (preserve the full destination)
		a.op(0xdac00064) // rbit x4, x3
		a.op(0xdac01084) // clz x4, x4
		if !a.write(i.Args[0], 4) {
			return false
		}
		a.patch(skip, len(a.code))
		return true
	case x.MUL, x.DIV:
		n := i.MemBytes * 8
		if r, ok := i.Args[0].(x.Reg); ok {
			_, n, _ = gpr(r)
		}
		if n != 32 && n != 64 || !a.read(3, i.Args[0]) {
			return false
		}
		if i.Op == x.DIV {
			a.unsignedDivide(n)
		} else {
			a.unsignedMultiply(n)
		}
		return true
	}
	return false
}

func (a *emitter) unsignedMultiply(n int) {
	if n == 32 {
		a.alu(0x9ba07c00, 4, 19, 3) // umull x4, w19, w3
		a.extract(21, 4, 32, 32)
		a.extract(19, 4, 0, 32)
	} else {
		a.alu(0x9bc07c00, 21, 19, 3) // umulh x21, x19, x3
		a.alu(0x9b007c00, 19, 19, 3) // mul x19, x19, x3
	}
	if !a.deadFlags {
		a.op(0xf10002bf) // cmp x21, #0
		a.op(0x9a9f07e6) // cset x6, ne

		a.setCarry(6)
		a.insert(27, 6, 28, 1)

	}
}

func (a *emitter) unsignedDivide(n int) {
	// EDX < divisor rules out both zero and a quotient larger than EAX.
	// For DIV r/m64 leave full 128-bit numerators to the interpreter.
	cond := uint32(3) // lo
	if n == 32 {
		a.alu(0x6b000000, 31, 21, 3) // cmp w21, w3
		a.extract(2, 19, 0, 32)
		a.alu(0xaa008000, 2, 2, 21) // orr x2, x2, x21, lsl #32
	} else {
		a.op(0xf10002bf) // cmp x21, #0
		a.op(0xfa400864) // ccmp x3, #0, #4, eq
		cond = 1         // ne
		a.load(2, 0, 0)
	}
	valid := len(a.code)
	a.op(0x54000000 | cond)
	a.imm(12, a.pc)
	a.finish(a.count)
	a.patch(valid, len(a.code))
	a.alu(0x9ac00800, 19, 2, 3)  // udiv x19, x2, x3
	a.alu(0x9b008800, 21, 19, 3) // msub x21, x19, x3, x2
}
