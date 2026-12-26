package jit

import "encoding/binary"

// Hoist temporary guest register loads and stores out of a register-only
// loop. All body instructions have already passed normal emission checks.
func (b *compiler) registerLoop(branch, cond uint32) bool {
	if b.page == nil || b.page.pageID == 0 || b.n == 0 || b.pc != b.start+4*uint64(b.n) ||
		b.nexits != 0 || b.nmiss != 0 || len(b.code) <= b.n*4 {
		return false
	}
	regs := hostReg
	free := [4]uint32{1, 2, 3, 5}
	used := 0
	overflow := false
	mapReg := func(g uint32, sp bool) uint32 {
		if g == 31 && !sp {
			return 31
		}
		if regs[g] == 0 {
			if used == len(free) {
				overflow = true
				return 0
			}
			regs[g] = free[used]
			used++
		}
		return regs[g]
	}
	var body [maxInstructions]uint32
	var dirty uint32
	data := b.page.data[b.start%pageSize:]
	for k := range b.n {
		op := binary.LittleEndian.Uint32(data[k*4:])
		f, ok := integerForm(op)
		if !ok {
			return false
		}
		if f.useA {
			op = op&^(31<<10) | mapReg(op>>10&31, false)<<10
		}
		dirty |= 1 << (op & 31)
		if f.useM {
			op = op&^(31<<16) | mapReg(op>>16&31, false)<<16
		}
		body[k] = op&^1023 | mapReg(op>>5&31, f.srcSP)<<5 | mapReg(op&31, f.dstSP)
	}
	if cond&0xff000000 == 0x54000000 {
		if cond&15 >= 14 {
			return false
		}
		cond ^= 1
	} else {
		cond = cond&^31 | mapReg(branch&31, false)
		cond ^= 1 << 24
	}
	if used == 0 || overflow {
		return false
	}
	transfer := func(op, mask uint32) {
		for g, r := range regs {
			if hostReg[g] == 0 && r != 0 && mask>>g&1 != 0 {
				b.word(op | uint32(g)<<10 | r)
			}
		}
	}
	b.code = b.code[:0]
	transfer(0xf9400000, ^uint32(0))
	start := b.base + len(b.code)
	for _, word := range body[:b.n] {
		b.word(word)
	}
	// Charge each iteration. Save the same live registers on a budget
	// exit and on fallthrough before handing scratch registers to chain.
	b.retire(b.n + 1)
	exit := len(b.code)
	b.word(0)
	b.jump(start)
	transfer(0xf9000000, dirty)
	b.imm(1, b.start+1)
	b.word(0xd65f03c0)
	b.patch(exit, cond)
	transfer(0xf9000000, dirty)
	b.chain(b.pc+4, false)
	return true
}
