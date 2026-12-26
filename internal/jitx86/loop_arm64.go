package jitx86

import x "golang.org/x/arch/x86/x86asm"

// A register-only loop cannot trap. Keep temporary registers live and
// materialize the final flags only when the loop actually yields or exits.
func (a *emitter) registerLoop(block []insn) bool {
	n := len(block)
	if n < 3 {
		return false
	}
	end := block[n-1]
	rel, ok := end.inst.Args[0].(x.Rel)
	next := end.pc + uint64(end.inst.Len)
	if !ok || next+uint64(rel) != a.first || (end.inst.Op != x.JNE && end.inst.Op != x.JE) {
		return false
	}
	last := &block[n-2].inst
	inc := last.Op == x.INC || last.Op == x.DEC
	if !inc && last.Op != x.CMP && last.Op != x.ADD && last.Op != x.SUB {
		return false
	}
	regs := liveGPR
	free := 5
	reg := func(arg x.Arg) (int, int) {
		r, _ := arg.(x.Reg)
		k, bits, _ := gpr(r)
		if bits < 32 {
			return 0, 0
		}
		if regs[k] == 0 {
			regs[k] = free
			free++
		}
		return regs[k], bits
	}
	var written [16]bool
	var carry x.Op
	for j := 0; j < n-1; j++ {
		i := &block[j].inst
		l, width := reg(i.Args[0])
		if l == 0 {
			return false
		}
		if i.Op != x.CMP {
			dst := i.Args[0].(x.Reg)
			idx, _, _ := gpr(dst)
			written[idx] = true
		}
		if j < n-2 {
			switch i.Op {
			case x.MOV:
			case x.XOR, x.OR, x.AND, x.ADD, x.SUB:
				carry = i.Op
			case x.SHL, x.SHR, x.SAR:
				k, ok := i.Args[1].(x.Imm)
				if !ok {
					return false
				}
				if int(k)&(width-1) != 0 {
					carry = i.Op
				}
			default:
				return false
			}
		}
		if _, imm := i.Args[1].(x.Imm); !imm && i.Op != x.DEC && i.Op != x.INC {
			if _, bits := reg(i.Args[1]); bits != width {
				return false
			}
		}
	}
	// INC and DEC preserve carry. A preceding logical operation clears it.
	if inc && carry != 0 && carry != x.XOR && carry != x.OR && carry != x.AND {
		return false
	}
	for i, h := range regs {
		if liveGPR[i] == 0 && h != 0 {
			a.load(h, 0, i*8)
		}
	}
	if inc && carry != 0 {
		a.imm(27, 1<<29)
	}
	start := len(a.code)
	for j := 0; j < n-2; j++ {
		i := &block[j].inst
		dst, width := reg(i.Args[0])
		op := plainALU(i.Op, width)
		if op == 0 {
			a.alu(plainALU(x.OR, width)|shiftOperand(i, width), dst, 31, dst)
			continue
		}
		left, right := dst, 3
		if i.Op == x.MOV {
			left = 31
		}
		if imm, ok := i.Args[1].(x.Imm); ok {
			if width == 32 {
				imm = x.Imm(uint32(imm))
			}
			a.imm(right, uint64(imm))
		} else {
			right, _ = reg(i.Args[1])
			if i.Op == x.MOV && j+1 < n-2 && right != dst {
				shift := &block[j+1].inst
				if shift.Args[0] == i.Args[0] && plainALU(shift.Op, width) == 0 {
					amount := shiftOperand(shift, width)
					j++
					use := &block[j+1].inst
					fold := j+1 < n-2 && use.Args[1] == i.Args[0] && use.Args[0] != i.Args[0] && use.Op != x.MOV
					// The shifted value is dead only if the next MOV replaces it
					// without reading it. Otherwise preserve it for the loop exit.
					if !fold || !overwritesTemp(&block[j+2].inst, i.Args[0]) {
						a.alu(op|amount, dst, 31, right)
					}
					if fold {
						out, _ := reg(use.Args[0])
						a.alu(plainALU(use.Op, width)|amount, out, out, right)
						j++
					}
					continue
				}
			}
		}
		a.alu(op, dst, left, right)
	}
	sub := last.Op != x.ADD && last.Op != x.INC
	op := uint32(0xab000000)
	if sub {
		op = 0xeb000000
	}
	l, width := reg(last.Args[0])
	if width == 32 {
		op &^= 1 << 31
	}
	if inc {
		// Update the loop counter in place. Its previous low byte is
		// reconstructed only once on exit for the auxiliary carry flag.
		a.op((op ^ 0x1a000000) | 1<<10 | uint32(l<<5|l))
	} else {
		a.alu(0xaa000000, 2, 31, l)
		if v, ok := last.Args[1].(x.Imm); ok {
			a.imm(3, uint64(v))
		} else {
			r, _ := reg(last.Args[1])
			a.alu(0xaa000000, 3, 31, r)
		}
		a.alu(op, 4, 2, 3)
		if last.Op != x.CMP {
			a.alu(0xaa000000, l, 31, 4)
		}
	}
	cond := uint32(0)
	if end.inst.Op == x.JNE {
		cond = 1
	}
	exit := len(a.code)
	a.op(0x54000000 | (cond ^ 1))
	// TBZ checks the budget without touching the guest condition codes.
	a.add(17, 17, int64(n))
	a.add(12, 17, int64(n-1))
	budget := len(a.code)
	a.op(0xb6f8000c)

	a.add(15, 15, 1)
	a.op(0x14000000 | uint32((start-len(a.code))/4)&0x3ffffff)
	a.patch(budget, len(a.code))
	a.add(17, 17, -int64(n))
	a.patch(exit, len(a.code))
	for i, h := range regs {
		if liveGPR[i] == 0 && written[i] {
			a.store(h, 0, i*8)
		}
	}
	if inc {
		a.alu(0xaa000000, 4, 31, l)
		if sub {
			a.add(2, l, 1)
		} else {
			a.add(2, l, -1)
		}
		a.imm(3, 1)
	}
	a.setFlags(2, 3, sub, inc, false)
	a.imm(12, next)
	a.imm(6, a.first)
	a.op(0x9a8c00cc | cond<<12)
	a.finish(n)
	a.count = n
	return true
}

func overwritesTemp(i *x.Inst, tmp x.Arg) bool {
	return i.Op == x.MOV && i.Args[0] == tmp && i.Args[1] != tmp
}

func plainALU(op x.Op, width int) uint32 {
	var word uint32
	switch op {
	case x.MOV, x.OR:
		word = 0xaa000000
	case x.XOR:
		word = 0xca000000
	case x.AND:
		word = 0x8a000000
	case x.ADD:
		word = 0x8b000000
	case x.SUB:
		word = 0xcb000000
	}
	if width == 32 {
		word &^= 1 << 31
	}
	return word
}

// ORR with a shifted second operand also handles a masked zero count.
func shiftOperand(i *x.Inst, width int) uint32 {
	shift := (uint32(i.Args[1].(x.Imm)) & uint32(width-1)) << 10
	switch i.Op {
	case x.SHR:
		shift |= 1 << 22
	case x.SAR:
		shift |= 2 << 22
	}
	return shift
}
