package jitx86

import x "golang.org/x/arch/x86/x86asm"

// Check the complete stack range before the first instruction. A page
// crossing retries in the interpreter, so earlier pushes can still retire.
func (b *emitter) stackBatch(block []insn) int {
	op := block[0].inst.Op
	push := op == x.PUSH
	n, end := stackGroup(block)
	if n < 2 {
		return 0
	}
	m := x.Mem{Base: x.RSP}
	if push {
		m.Disp = -int64(n * 8)
	}
	if !b.span(m, 64, n*8, push) {
		return 0
	}
	j := 0
	for k := 0; k < end; k++ {
		i := &block[k].inst
		if i.Op == x.RET {
			b.add(0x49, 0x8b, 0x53, byte(j*8))
			b.end = true
			break
		}
		if i.Op != op {
			b.discard, b.deferFlags = false, false
			b.instruction(i)
			continue
		}
		off := byte(i.Args[0].(x.Reg)-x.RAX) * 8
		if push {
			b.add(0x48, 0x8b, 0x5f, off, 0x49, 0x89, 0x5b, byte((n-1-j)*8))
		} else {
			b.add(0x49, 0x8b, 0x5b, byte(j*8), 0x48, 0x89, 0x5f, off)
		}
		j++
	}
	if !push {
		b.add(0x49, 0x83, 0xc0, byte(n*8))
	}
	b.add(0x4c, 0x89, 0x47, 32)
	return end
}

// Adjacent scalar transfers can share a translation if the base and
// access type stay fixed. Preserve instruction order for overlaps.
func (b *emitter) movBatch(block []insn) int {
	index := 1
	if _, ok := block[0].inst.Args[0].(x.Mem); ok {
		index = 0
	}
	base, ok := block[0].inst.Args[index].(x.Mem)
	if !ok || base.Base < x.RAX || base.Base > x.R15 || base.Index != 0 {
		return 0
	}
	lo, hi := base.Disp, base.Disp
	n := 0
	for k := 0; k < len(block); k++ {
		i := &block[k].inst
		if i.Op != x.MOV || i.MemBytes == 0 || i.AddrSize != 64 {
			break
		}
		m, mem := i.Args[index].(x.Mem)
		reg, ok := i.Args[index^1].(x.Reg)
		if !mem || !ok || m.Base != base.Base || m.Index != 0 || m.Segment != base.Segment {
			break
		}
		off, w := gpr(reg)
		if w != i.MemBytes || m.Disp < -1<<31 || m.Disp > 1<<31-1 {
			break
		}
		a, z := min(lo, m.Disp), max(hi, m.Disp+int64(w))
		if z-a > 120 {
			break
		}
		lo, hi = a, z
		n++
		if index == 1 && int(off>>3) == int(base.Base-x.RAX) {
			break
		}
	}
	if n < 2 {
		return 0
	}
	base.Disp = lo
	if !b.span(base, 64, int(hi-lo), index == 0) {
		return 0
	}
	for k := 0; k < n; k++ {
		i := &block[k].inst
		m := i.Args[index].(x.Mem)
		if m.Disp != lo {
			b.add(0x4d, 0x8d, 0x5b, byte(m.Disp-lo))
			lo = m.Disp
		}
		b.load(i.Args[1], i.MemBytes, 3, false)
		b.store(i.Args[0], i.MemBytes, 3)
	}
	return n
}
