package jitx86

import (
	"encoding/binary"
	"math/bits"
	"unsafe"

	"github.com/ClarkQAQ/podkit/internal/x86"
	x "golang.org/x/arch/x86/x86asm"
)

const compileThreshold = 2
const hintSlots = 256

func (e *Engine) prepareHints() {
	e.compiler.hot = e.current != nil && e.current.run >= hintThreshold
	if e.compiler.hot {
		e.hinted = true
	}
}

type sideExit struct {
	branch, count int
	pc            uint64
	flags         x.Op
}

// X0 and X1 point to the CPU and TLB. X2-X4 hold operands and result,
// X5-X7 compute flags, X8-X11 translate memory, X12 holds a branch target.
type emitter struct {
	sides                    []sideExit
	fixups                   []pendingLink
	frame                    frameGroup
	targets                  map[uint16]block
	entry                    uintptr
	concurrent, hot          bool
	first                    uint64
	deadFlags                bool
	deferFlags, pendingFlags bool
	nzcv, prev               x.Op
	more, follow             bool
	code                     []byte
	pc, next                 uint64
	count                    int
	inst                     *x.Inst
	miss                     []int
	faults                   []faultExit
}

const (
	flags = int(unsafe.Offsetof(x86.CPU{}.RFLAGS))
)

func (a *emitter) op(op uint32) { a.code = binary.LittleEndian.AppendUint32(a.code, op) }
func (a *emitter) imm(dst int, v uint64) {
	if ^v <= 65535 {
		a.op(0x92800000 | uint32(^v)<<5 | uint32(dst))
		return
	}
	a.op(0xd2800000 | uint32(v&65535)<<5 | uint32(dst))
	for shift := 16; shift < 64; shift += 16 {
		if w := uint32(v >> shift & 65535); w != 0 {
			a.op(0xf2800000 | uint32(shift/16)<<21 | w<<5 | uint32(dst))
		}
	}
}
func (a *emitter) load(dst, base, off int) {
	if base == 0 && off < 128 && liveGPR[off/8] != 0 {
		a.alu(0xaa000000, dst, 31, liveGPR[off/8])
		return
	}
	a.op(0xf9400000 | uint32(off/8<<10|base<<5|dst))
}
func (a *emitter) store(src, base, off int) {
	if base == 0 && off < 128 && liveGPR[off/8] != 0 {
		a.alu(0xaa000000, liveGPR[off/8], 31, src)
		return
	}
	a.op(0xf9000000 | uint32(off/8<<10|base<<5|src))
}
func (a *emitter) alu(op uint32, dst, left, right int) { a.op(op | uint32(right<<16|left<<5|dst)) }
func (a *emitter) extract(dst, src, bit, n int) {
	a.op(0xd3400000 | uint32(bit<<16|(bit+n-1)<<10|src<<5|dst))
}
func (a *emitter) insert(dst, src, bit, n int) {
	a.op(0xb3400000 | uint32((-bit&63)<<16|(n-1)<<10|src<<5|dst))
}
func (a *emitter) add(dst, src int, v int64) {
	if a.addImmediate(dst, src, v, 64) {
		return
	}
	a.imm(11, uint64(v))
	a.alu(0x8b000000, dst, src, 11)
}
func (a *emitter) addImmediate(dst, src int, v int64, width int) bool {
	if v <= -4096 || v >= 4096 {
		return false
	}
	op := uint32(0x91000000)
	if v < 0 {
		op |= 1 << 30
		v = -v
	}
	if width == 32 {
		op &^= 1 << 31
	}
	a.op(op | uint32(v)<<10 | uint32(src<<5|dst))
	return true
}

func (a *emitter) finish(count int) {
	a.imm(11, uint64(count))
	a.op(0xd65f03c0)
}
func (a *emitter) branchMiss(op uint32) { a.miss = append(a.miss, len(a.code)); a.op(op) }
func (a *emitter) patch(at, target int) {
	b := a.code[at:]
	binary.LittleEndian.PutUint32(b, binary.LittleEndian.Uint32(b)|uint32((target-at)/4&0x7ffff)<<5)
}

type faultExit struct {
	branch      int
	hint, empty int
	pc          uint64
	count, size int
	write       bool
}

// Keep the followed path contiguous. A side exit sees the flags and
// operands from its own branch. A TLB miss still has its guest address in X8.
func (a *emitter) exits() {
	for _, edge := range a.sides {
		a.patch(edge.branch, len(a.code))
		if op := edge.flags; op != 0 {
			a.setFlags(2, 3, op == x.CMP || op == x.SUB, false, op == x.AND || op == x.TEST || op == x.OR || op == x.XOR)
		}
		a.link(edge.pc, edge.count)
		a.imm(12, edge.pc)
		a.finish(edge.count)
	}
	for _, fault := range a.faults {
		a.patch(fault.branch, len(a.code))
		if fault.hint != 0 {
			a.patch(fault.empty, len(a.code))
			a.probe(fault.write, fault.size)
			miss := len(a.code)
			a.op(0x54000008)
			a.op(0x9274cd0b) // and x11,x8,#-4096
			a.alu(0xaa200000, 11, 31, 11)
			a.store(11, 1, fault.hint)
			a.store(10, 1, fault.hint+8)
			a.op(0x14000000 | uint32((fault.branch+4-len(a.code))/4)&0x3ffffff)
			a.patch(miss, len(a.code))
		}
		a.store(8, 1, int(unsafe.Offsetof(tlb{}.addr)))
		a.imm(9, uint64(fault.size))
		a.store(9, 1, int(unsafe.Offsetof(tlb{}.size)))
		if fault.write {
			a.imm(9, 1)
			a.store(9, 1, int(unsafe.Offsetof(tlb{}.write)))
		} else {
			a.store(31, 1, int(unsafe.Offsetof(tlb{}.write)))
		}
		a.imm(12, fault.pc)
		a.finish(fault.count)
	}
}

func (a *emitter) probe(write bool, n int) {
	a.op(0x926cdd09) // Clear slot bits. EON below leaves just the offset on a hit.
	a.extract(10, 8, 12, 8)
	a.alu(0x8b001400, 10, 1, 10) // &table.pages[slot]
	if write {
		a.op(0xa941294b)
	} else {
		a.op(0xa940294b)
	}
	a.alu(0xca200000, 11, 11, 9)
	a.op(0xf100001f | uint32((4096-n)<<10|11<<5))
}

// Resolve X8 to a page-local host pointer before any architectural writes.
func (a *emitter) translate(width int, write bool) { a.translateReg(width, write, false) }
func (a *emitter) translateReg(width int, write, reg bool) {
	n := width / 8
	a.miss = a.miss[:0]

	f := faultExit{pc: a.pc, count: a.count, size: n, write: write}
	if a.hot && !a.concurrent {
		// The last page used by this PC can load independently of the address
		// calculation. Validate the full tag, access mode and span every time.
		slot := (a.pc ^ a.pc>>11) & (hintSlots - 1)
		if write {
			slot += hintSlots
		}
		f.hint = int(unsafe.Offsetof(tlb{}.hints)) + int(slot)*16
		a.load(11, 1, f.hint)
		a.load(10, 1, f.hint+8)
		f.empty = len(a.code)
		a.op(0xb400000b) // cbz x11, indexed probe
		a.alu(0xca200000, 11, 11, 8)
		a.op(0xf100001f | uint32((4096-n)<<10|11<<5))
	} else {
		a.probe(write, n)
	}
	f.branch = len(a.code)
	a.op(0x54000008)
	a.faults = append(a.faults, f)
	if !reg {
		a.alu(0x8b000000, 10, 10, 8)
	}
	// A shared block also runs in serial turns. Order guest memory
	// accesses on weakly ordered hosts only while other vCPUs can run.
	if a.concurrent {
		a.load(9, 1, int(unsafe.Offsetof(tlb{}.parallel)))
		a.op(0xb4000049) // cbz x9, +8
		a.op(0xd5033bbf) // dmb ish
	}
}

// All guards precede the first architectural write. Their shared exit
// resumes the interpreter at the current x86 instruction.
func (a *emitter) guardExit() {
	skip := len(a.code)
	a.op(0x14000000)
	for _, at := range a.miss {
		a.patch(at, len(a.code))
	}
	a.imm(12, a.pc)
	a.finish(a.count)
	binary.LittleEndian.PutUint32(a.code[skip:], 0x14000000|uint32((len(a.code)-skip)/4))
}

func gpr(r x.Reg) (idx, width, shift int) {
	switch {
	case r >= x.RAX && r <= x.R15:
		return int(r - x.RAX), 64, 0
	case r >= x.EAX && r <= x.R15L:
		return int(r - x.EAX), 32, 0
	case r >= x.AX && r <= x.R15W:
		return int(r - x.AX), 16, 0
	case r >= x.SPB && r <= x.R15B:
		return int(r-x.SPB) + 4, 8, 0
	case r >= x.AH && r <= x.BH:
		return int(r - x.AH), 8, 8
	case r >= x.AL && r <= x.BL:
		return int(r - x.AL), 8, 0
	}
	return 0, 0, 0
}

var liveGPR = [16]int{19, 20, 21, 22, 23, 24, 25, 26, 14, 12: 13, 13: 16}

func (a *emitter) address(m x.Mem) bool {
	base := 8
	switch m.Base {
	case x.RIP, x.EIP:
		a.imm(8, a.next+uint64(m.Disp))
	case 0:
		a.imm(8, uint64(m.Disp))
	default:
		if m.Base >= x.RAX && m.Base <= x.R15 && liveGPR[m.Base-x.RAX] != 0 {
			base = liveGPR[m.Base-x.RAX]
		} else if !a.read(8, m.Base) {
			return false
		}
		if m.Disp != 0 || (m.Index == 0 && base != 8) {
			a.add(8, base, m.Disp)
			base = 8
		}
	}
	if m.Index != 0 {
		idx := 9
		if m.Index >= x.RAX && m.Index <= x.R15 && liveGPR[m.Index-x.RAX] != 0 {
			idx = liveGPR[m.Index-x.RAX]
		} else if !a.read(9, m.Index) {
			return false
		}
		if m.Scale == 0 {
			return false
		}
		a.alu(0x8b000000|uint32(bits.TrailingZeros8(m.Scale))<<10, 8, base, idx)
	}
	if a.inst.AddrSize == 32 {
		a.extract(8, 8, 0, 32)
	}
	if a.inst.Op != x.LEA && (m.Segment == x.FS || m.Segment == x.GS) {
		off := int(unsafe.Offsetof(x86.CPU{}.FS))
		if m.Segment == x.GS {
			off += 8
		}
		a.load(9, 0, off)
		a.alu(0x8b000000, 8, 8, 9)
	}
	return true
}

type frameGroup struct {
	start, end int
	low, high  int64
}

// Adjacent fields of the same stack frame or structure share a single
// translation. Keep X10 live only across operations that cannot clobber it
// or change the guest base. The first fault check spans the entire group.
func (a *emitter) group(block []insn) {
	var base x.Reg
	var write bool
	var g frameGroup
	for k := range block[:min(9, len(block))] {
		i := &block[k].inst
		dst, src := i.Args[0], i.Args[1]
		switch i.Op {
		case x.MOV, x.MOVZX, x.MOVSX, x.MOVSXD, x.CMP, x.TEST:
		case x.ADD, x.SUB, x.XOR, x.AND, x.OR, x.INC, x.DEC, x.NEG:
			if _, ok := dst.(x.Mem); ok {
				return
			}
		case x.LEA:
			if k == 0 {
				return
			}
		case x.JE, x.JNE, x.JL, x.JLE, x.JG, x.JGE, x.JB, x.JBE, x.JA, x.JAE, x.JS, x.JNS:
			if k == 0 {
				return
			}
			continue
		default:
			return
		}
		if i.Op != x.LEA && i.MemBytes != 0 {
			m, first := dst.(x.Mem)
			if !first {
				m, _ = src.(x.Mem)
			}
			store := first && i.Op == x.MOV
			if m.Index != 0 || m.Base < x.RAX || m.Base > x.R15 || m.Segment == x.FS || m.Segment == x.GS || i.AddrSize != 64 || m.Disp < -512 || m.Disp > 512 || i.MemBytes > 8 {
				return
			}
			if k == 0 {
				base, write = m.Base, store
				g = frameGroup{start: a.count, low: m.Disp, high: m.Disp + int64(i.MemBytes)}
			} else {
				if m.Base != base || store != write {
					return
				}
				g.low = min(g.low, m.Disp)
				g.high = max(g.high, m.Disp+int64(i.MemBytes))
				g.end = a.count + k + 1
				a.frame = g
			}
		} else if k == 0 {
			return
		}
		if reg, ok := dst.(x.Reg); ok && i.Op != x.CMP && i.Op != x.TEST {
			idx, width, _ := gpr(reg)
			if width == 0 || idx == int(base-x.RAX) {
				return
			}
		}
	}
}

func (a *emitter) scalar(m x.Mem, n int, write bool, reg int) bool {
	op := uint32(0x39000000) | uint32(bits.TrailingZeros(uint(n)))<<30
	if !write {
		op |= 1 << 22
	}
	base := 10
	if g := a.frame; a.count < g.end {
		off := m.Disp - g.low
		if a.count == g.start {
			m.Disp = g.low
			if !a.address(m) {
				return false
			}
			a.translate(int(g.high-g.low)*8, write)
		}
		if off%int64(n) == 0 {
			op |= uint32(off/int64(n)) << 10
		} else {
			a.add(11, 10, off)
			base = 11
		}
	} else {
		if !a.address(m) {
			return false
		}
		a.translateReg(n*8, write, true)
		op ^= 0x01286800 // [x10,x8] uses the host bias directly
	}
	a.op(op | uint32(base<<5|reg))
	return true
}

func (a *emitter) read(dst int, arg x.Arg) bool {
	switch v := arg.(type) {
	case x.Reg:
		k, n, s := gpr(v)
		if n == 0 {
			return false
		}
		if liveGPR[k] != 0 && n != 64 {
			a.extract(dst, liveGPR[k], s, n)
			return true
		}
		a.load(dst, 0, k*8)
		if n != 64 {
			a.extract(dst, dst, s, n)
		}
	case x.Imm:
		a.imm(dst, uint64(v))
	case x.Rel:
		a.imm(dst, a.next+uint64(v))
	case x.Mem:
		n := a.inst.MemBytes
		if n != 1 && n != 2 && n != 4 && n != 8 {
			return false
		}
		return a.scalar(v, n, false, dst)
	default:
		return false
	}
	return true
}
func (a *emitter) write(arg x.Arg, src int) bool {
	switch v := arg.(type) {
	case x.Reg:
		k, n, s := gpr(v)
		if n == 0 {
			return false
		}
		if liveGPR[k] != 0 && n != 64 {
			if n == 32 {
				a.alu(0x2a000000, liveGPR[k], 31, src)
			} else {
				a.insert(liveGPR[k], src, s, n)
			}
			return true
		}
		if n < 32 {
			a.load(7, 0, k*8)
			a.insert(7, src, s, n)
			src = 7
		}
		if n == 32 {
			a.extract(src, src, 0, 32)
		}
		a.store(src, 0, k*8)
	case x.Mem:
		n := a.inst.MemBytes
		if n != 1 && n != 2 && n != 4 && n != 8 {
			return false
		}
		return a.scalar(v, n, true, src)
	default:
		return false
	}
	return true
}

// Preserve NZCV in its native layout between blocks. Carry is inverted
// for unsigned comparisons. Only parity branches and exits fold the low byte.
func (a *emitter) setFlags(left, right int, sub, inc, logic bool) {
	if inc {
		a.extract(6, 27, 29, 1)
	}
	a.op(0xd53b421b) // mrs x27,nzcv
	if inc {
		a.insert(27, 6, 29, 1)
	} else if !sub {
		a.op(0xd263037b) // eor x27,x27,#1<<29
	}
	if !logic {
		a.alu(0xca000000, 6, left, right)
		a.alu(0xca000000, 6, 6, 4)
		a.insert(27, 6, 8, 8)
	}
	a.insert(27, 4, 0, 8)
}

// A narrow ALU operation shifts away upper bits. High-byte registers
// still need extraction. Preserve deferred operands for the side exit.
func (a *emitter) operand(dst, n int, arg x.Arg) (int, bool) {
	if !a.deferFlags {
		if r, ok := arg.(x.Reg); ok {
			idx, width, shift := gpr(r)
			if width == n && liveGPR[idx] != 0 && shift == 0 {
				return liveGPR[idx], true
			}
		}
	}
	return dst, a.read(dst, arg)
}

func (a *emitter) arithmetic(i *x.Inst) bool {
	dst, src := i.Args[0], i.Args[1]
	n := i.MemBytes * 8
	if r, ok := dst.(x.Reg); ok {
		_, n, _ = gpr(r)
	}
	if n != 64 && n != 32 && n != 16 && n != 8 {
		return false
	}
	if r, ok := dst.(x.Reg); ok && src == r && (i.Op == x.XOR || i.Op == x.SUB) {
		if !a.deadFlags {
			a.op(0xd2ac001b)
		} // ZF and inverted CF
		return a.write(r, 31)
	}
	if r, ok := dst.(x.Reg); ok && a.deadFlags && n >= 32 {
		if i.Op == x.CMP || i.Op == x.TEST {
			if _, mem := src.(x.Mem); !mem {
				return true
			}
		}
		idx, _, _ := gpr(r)
		if out, op := liveGPR[idx], plainALU(i.Op, n); out != 0 && op != 0 {
			if v, ok := src.(x.Imm); ok && (i.Op == x.ADD || i.Op == x.SUB) {
				if i.Op == x.SUB {
					v = -v
				}
				if a.addImmediate(out, out, int64(v), n) {
					return true
				}
			}
			right, ok := a.operand(3, n, src)
			if !ok {
				return false
			}
			a.alu(op, out, out, right)
			return true
		}
	}
	left, ok := a.operand(2, n, dst)
	if !ok {
		return false
	}
	right := 3
	_, memory := dst.(x.Mem)
	store := memory && i.Op != x.CMP && i.Op != x.TEST
	if store {
		a.translate(n, true)
	}
	inc := i.Op == x.INC || i.Op == x.DEC
	if i.Op == x.NEG {
		right, left = left, 31
	} else if inc {
		a.imm(3, 1)
	} else if right, ok = a.operand(3, n, src); !ok {
		return false
	}
	var op uint32
	sub, logic := false, false
	switch i.Op {
	case x.ADC, x.SBB:
		if n < 32 {
			return false
		}
		a.extract(6, 27, 29, 1)
		if i.Op == x.SBB {
			a.op(0xf10004df) // C = !CF
			op, sub = 0xfa000000, true
		} else {
			a.alu(0xeb000000, 31, 31, 6) // C = CF
			op = 0xba000000
		}
	case x.ADD, x.INC:
		op = 0xab000000
	case x.SUB, x.CMP, x.DEC, x.NEG:
		op, sub = 0xeb000000, true
	case x.XOR:
		op, logic = 0xca000000, true
	case x.AND, x.TEST:
		op, logic = 0xea000000, true
	case x.OR:
		op, logic = 0xaa000000, true
	default:
		return false
	}
	if n < 64 {
		op &^= 1 << 31
	}
	if n < 32 {
		a.alu(0x2a000000|uint32(32-n)<<10, 5, 31, left)
		a.alu(op|uint32(32-n)<<10, 4, 5, right)
	} else {
		a.alu(op, 4, left, right)
	}
	if (i.Op == x.OR || i.Op == x.XOR) && !a.deadFlags {
		if n == 64 {
			a.alu(0xea000000, 31, 4, 4)
		} else {
			a.alu(0x6a000000, 31, 4, 4)
		}
	}
	if n < 32 {
		a.extract(4, 4, 32-n, n)
	}
	if a.deferFlags {
		a.pendingFlags = true
	} else if !a.deadFlags {
		a.setFlags(left, right, sub, inc, logic)
	}
	a.nzcv = i.Op
	if store {
		a.op(0x39000000 | uint32(bits.TrailingZeros(uint(n/8)))<<30 | uint32(10<<5|4))
		return true
	}
	return i.Op == x.CMP || i.Op == x.TEST || a.write(dst, 4)
}
func (a *emitter) condition(op x.Op) (uint32, bool) {
	if op == x.JP || op == x.JNP {
		a.alu(0xca401000, 6, 27, 27)
		a.alu(0xca400800, 6, 6, 6)
		a.alu(0xca400400, 6, 6, 6)
		a.extract(6, 6, 0, 1)
		a.op(0xf10000df)
		if op == x.JP {
			return 0, true
		}
		return 1, true
	}
	carry := op == x.JAE || op == x.JB || op == x.JA || op == x.JBE
	if a.prev == 0 || carry && a.prev != x.SUB && a.prev != x.CMP && a.prev != x.NEG && a.prev != x.SBB {
		a.op(0xd51b421b) // msr nzcv,x27
	}
	switch op {
	case x.JE:
		return 0, true
	case x.JNE:
		return 1, true
	case x.JAE:
		return 2, true
	case x.JB:
		return 3, true
	case x.JS:
		return 4, true
	case x.JNS:
		return 5, true
	case x.JO:
		return 6, true
	case x.JNO:
		return 7, true
	case x.JA:
		return 8, true
	case x.JBE:
		return 9, true
	case x.JGE:
		return 10, true
	case x.JL:
		return 11, true
	case x.JG:
		return 12, true
	case x.JLE:
		return 13, true
	}
	return 0, false
}

const linkWords = 5

// X17 starts at -budget. Charge the current block here only if both
// blocks fit. Otherwise the normal return path charges it once in enter.
func (a *emitter) chargeLink(count, next int) int {
	a.op(0xb100023f | uint32(count+next)<<10) // cmn x17, #total
	exhausted := len(a.code)
	a.op(0x5400000c) // b.gt
	a.add(17, 17, int64(count))
	a.add(15, 15, 1)
	return exhausted
}

func (a *emitter) loop() {
	n := a.count + 1
	exhausted := a.chargeLink(n, n)
	a.op(0x14000000 | uint32(-len(a.code)/4)&0x03ffffff)
	a.patch(exhausted, len(a.code))
	a.imm(12, a.first)
	a.finish(n)
}

// A direct edge is valid for the lifetime of this exact code page.
// Keep the normal exit if executing the entire target could exceed budget.
func (a *emitter) link(pc uint64, count int) {
	if pc>>12 != a.first>>12 || a.entry == 0 {
		return
	}
	dest := uint16(pc & 4095)
	target, ok := a.targets[dest]
	if target.entry == 0 {
		if a.targets != nil && !a.concurrent && !ok {
			a.fixups = append(a.fixups, pendingLink{a.entry + uintptr(len(a.code)), dest, uint8(count)})
			a.op(0x14000000 | linkWords)
			for range linkWords - 1 {
				a.op(0xd503201f)
			}
		}
		return
	}
	a.emitLink(count, target)
}

// Only the private execution slot patches forward edges. A shared arena
// may already be executing that code on another CPU.
func (e *Engine) resolve(p *codePage, off uint16, b block) {
	unresolved := p.pending[:0]
	for _, edge := range p.pending {
		if edge.dest != off {
			unresolved = append(unresolved, edge)
			continue
		}
		var buf [4 * linkWords]byte
		link := emitter{entry: edge.at, code: buf[:0]}
		link.emitLink(int(edge.count), b)
		e.arena.Rewrite(edge.at, link.code)
	}
	p.pending = append(unresolved, e.compiler.fixups...)
}

func (a *emitter) emitLink(count int, target block) {
	exhausted := a.chargeLink(count, int(target.count))
	delta := int64(target.entry-a.entry) - int64(len(a.code))
	a.op(0x14000000 | uint32(delta/4)&0x03ffffff)
	a.patch(exhausted, len(a.code))
}

func (a *emitter) conditional(i *x.Inst) (bool, bool) {
	dst, src := i.Args[0], i.Args[1]
	if target, ok := dst.(x.Rel); ok {
		cond, ok := a.condition(i.Op)
		if !ok {
			return false, false
		}
		if a.next+uint64(target) == a.first {
			// A taken backedge can stay inside the block.
			leave := len(a.code)
			a.op(0x54000000 | (cond ^ 1))
			a.loop()
			a.patch(leave, len(a.code))
			a.imm(12, a.next)
			return true, true
		}
		if a.more || a.entry != 0 {
			exit := a.next + uint64(target)
			if a.follow {
				exit = a.next
				cond ^= 1
			}
			edge := sideExit{branch: len(a.code), count: a.count + 1, pc: exit}
			if a.pendingFlags {
				edge.flags = a.prev
				a.pendingFlags = false
			}
			a.sides = append(a.sides, edge)
			a.op(0x54000000 | cond)
			if !a.more {
				a.link(a.next, a.count+1)
				a.imm(12, a.next)
				return true, true
			}
			return true, false
		}
		a.imm(12, a.next)
		a.imm(6, a.next+uint64(target))
		a.op(0x9a8c00cc | cond<<12)
		return true, true
	}
	var op x.Op
	switch i.Op {
	case x.CMOVA, x.SETA:
		op = x.JA
	case x.CMOVAE, x.SETAE:
		op = x.JAE
	case x.CMOVB, x.SETB:
		op = x.JB
	case x.CMOVBE, x.SETBE:
		op = x.JBE
	case x.CMOVE, x.SETE:
		op = x.JE
	case x.CMOVG, x.SETG:
		op = x.JG
	case x.CMOVGE, x.SETGE:
		op = x.JGE
	case x.CMOVL, x.SETL:
		op = x.JL
	case x.CMOVLE, x.SETLE:
		op = x.JLE
	case x.CMOVNE, x.SETNE:
		op = x.JNE
	case x.CMOVNO, x.SETNO:
		op = x.JNO
	case x.CMOVNP, x.SETNP:
		op = x.JNP
	case x.CMOVNS, x.SETNS:
		op = x.JNS
	case x.CMOVO, x.SETO:
		op = x.JO
	case x.CMOVP, x.SETP:
		op = x.JP
	case x.CMOVS, x.SETS:
		op = x.JS

	default:
		return false, false
	}
	if src != nil {
		if !a.read(2, dst) || !a.read(3, src) {
			return false, false
		}
		if i.MemBytes != 0 {
			a.prev = 0
		}
		cond, _ := a.condition(op)
		a.op(0x9a820064 | cond<<12)
	} else {
		cond, _ := a.condition(op)
		a.op(0x9a9f07e4 | (cond^1)<<12)
	}
	return a.write(dst, 4), false
}

// Form simple addresses in the destination itself. A W register
// destination also zero-extends the result of a 32-bit LEA.
func (a *emitter) lea(dst x.Reg, m x.Mem) bool {
	idx, width, _ := gpr(dst)
	out := liveGPR[idx]
	if width < 32 || out == 0 || m.Base < x.RAX || m.Base > x.R15 {
		return false
	}
	base := liveGPR[m.Base-x.RAX]
	if base == 0 {
		return false
	}
	if m.Index == 0 {
		return a.addImmediate(out, base, m.Disp, width)
	}
	if m.Disp != 0 || m.Scale == 0 || m.Index < x.RAX || m.Index > x.R15 || liveGPR[m.Index-x.RAX] == 0 {
		return false
	}
	a.alu(plainALU(x.ADD, width)|uint32(bits.TrailingZeros8(m.Scale))<<10, out, base, liveGPR[m.Index-x.RAX])
	return true
}

func (a *emitter) move32(out int, src x.Arg) bool {
	switch v := src.(type) {
	case x.Imm:
		a.imm(out, uint64(uint32(v)))
	case x.Mem:
		return a.read(out, v)
	case x.Reg:
		idx, w, shift := gpr(v)
		if w == 0 || w > 32 {
			return false
		}
		if h := liveGPR[idx]; h != 0 {
			a.extract(out, h, shift, w)
		} else {
			// A narrow LDR from the spilled register zero-extends directly.
			offset := (idx*64 + shift) / w
			a.op(0x39400000 | uint32(bits.TrailingZeros(uint(w/8)))<<30 | uint32(offset<<10|out))
		}
	default:
		return false
	}
	return true
}

func (a *emitter) instruction(i *x.Inst) (ok, stop bool) {
	dst, src := i.Args[0], i.Args[1]
	switch i.Op {
	case x.CVTSI2SD, x.ADDSD, x.SUBSD, x.MULSD:
		return a.scalarDouble(i), false
	case x.FISTP, x.FISTTP, x.FIST, x.FSUBP, x.FCOMI, x.FCOMIP, x.FUCOMI, x.FUCOMIP, x.FADD, x.FXCH, x.FLDCW, x.FNSTCW, x.FMUL, x.FLD, x.FILD, x.FLD1, x.FLDZ, x.FST, x.FSTP, x.FMULP:
		return a.extended(i), false
	case x.UNPCKLPD, x.UNPCKHPD, x.PUNPCKLQDQ, x.PUNPCKHQDQ, x.MOVUPS, x.MOVUPD, x.MOVDQU, x.MOVAPS, x.MOVAPD, x.MOVDQA, x.MOVQ, x.MOVD, x.MOVSD_XMM, x.MOVHPS, x.MOVHPD, x.MOVLPS, x.MOVLPD, x.PXOR, x.XORPD, x.XORPS:
		return a.vectorMove(i), false
	case x.MOVSB, x.STOSB, x.STOSD:
		if i.Op == x.MOVSB && i.Len == 1 {
			return a.moveByte(i), false
		}
		return a.repeat(i), true
	case x.ROL, x.ROR:
		return a.rotate(i), false
	case x.SHLD, x.SHRD:
		return a.doubleShift(i), false
	case x.SHL, x.SAR, x.SHR:
		return a.shift(i), false
	case x.BT:
		return a.bitTest(i), false
	case x.COMISD, x.UCOMISD, x.COMISS, x.UCOMISS:
		return a.compareFloat(i), false
	case x.MUL, x.DIV, x.BSF, x.CDQE:
		return a.product(i), false
	case x.IMUL:
		return a.multiply(i), false
	case x.NOP, x.PREFETCHNTA, x.PREFETCHT0, x.PREFETCHT1, x.PREFETCHT2, x.PREFETCHW:
		return true, false
	case x.MOV, x.MOVZX, x.MOVSX, x.MOVSXD:
		if i.Op == x.MOV || i.Op == x.MOVZX {
			if r, ok := dst.(x.Reg); ok && r >= x.EAX && r <= x.R15L && liveGPR[r-x.EAX] != 0 {
				return a.move32(liveGPR[r-x.EAX], src), false
			}
			if r, ok := dst.(x.Reg); ok && r >= x.RAX && r <= x.R15 && liveGPR[r-x.RAX] != 0 {
				return a.read(liveGPR[r-x.RAX], src), false
			}
			if r, ok := src.(x.Reg); ok && r >= x.RAX && r <= x.R15 && liveGPR[r-x.RAX] != 0 {
				return a.write(dst, liveGPR[r-x.RAX]), false
			}
		}
		if !a.read(4, src) {
			return false, false
		}
		if i.Op == x.MOVSX || i.Op == x.MOVSXD {
			n := i.MemBytes * 8
			if r, ok := src.(x.Reg); ok {
				_, n, _ = gpr(r)
			}
			if n == 0 {
				return false, false
			}
			a.op(0x93400084 | uint32(n-1)<<10)
		}
		return a.write(dst, 4), false
	case x.LEA:
		m, ok := src.(x.Mem)
		if r, reg := dst.(x.Reg); ok && reg && i.AddrSize == 64 && a.lea(r, m) {
			return true, false
		}
		return ok && a.address(m) && a.write(dst, 8), false
	case x.JMP:
		if a.follow {
			return true, false
		}
		if rel, ok := dst.(x.Rel); ok && a.next+uint64(rel) == a.first {
			a.loop()
			return true, true
		}
		if rel, ok := dst.(x.Rel); ok {
			a.link(a.next+uint64(rel), a.count+1)
		}
		return a.read(12, dst), true
	case x.CALL, x.PUSH:
		if i.DataSize == 16 {
			return false, false
		}
		if !a.follow && !a.read(12, dst) {
			return false, false
		}
		a.add(8, 23, -8)
		a.translate(64, true)
		if i.Op == x.CALL {
			a.imm(2, a.next)
			a.store(2, 10, 0)
		} else {
			a.store(12, 10, 0)
		}
		a.store(8, 0, 32)
		if rel, ok := dst.(x.Rel); ok && i.Op == x.CALL && !a.follow {
			a.link(a.next+uint64(rel), a.count+1)
		}
		return true, i.Op == x.CALL && !a.follow
	case x.RET, x.POP:
		if i.DataSize == 16 || i.Op == x.RET && dst != nil {
			return false, false
		}
		a.load(8, 0, 32)
		a.translate(64, false)
		a.load(12, 10, 0)
		a.add(23, 23, 8)
		if i.Op == x.RET {
			return true, true
		}
		_, reg := dst.(x.Reg)
		return reg && a.write(dst, 12), false
	case x.CMPXCHG:
		return a.compareExchange(i), false
	case x.XCHG:
		return i.MemBytes == 0 && a.read(2, dst) && a.read(3, src) && a.write(dst, 3) && a.write(src, 2), false
	case x.NOT:
		if !a.read(2, dst) {
			return false, false
		}
		a.alu(0xaa200000, 4, 31, 2)
		return a.write(dst, 4), false
	case x.ADC, x.SBB, x.NEG, x.CMP, x.TEST, x.ADD, x.SUB, x.INC, x.DEC, x.XOR, x.OR, x.AND:
		return a.arithmetic(i), false
	default:
		return a.conditional(i)
	}
}

// Only a register operation that cannot trap may hide the preceding flags.
func overwriteFlags(i *x.Inst) bool {
	switch i.Op {
	case x.NEG, x.CMP, x.TEST, x.ADD, x.SUB, x.XOR, x.OR, x.AND:
		r, ok := i.Args[0].(x.Reg)
		if !ok || r < x.AL || r > x.R15 {
			return false
		}
		switch b := i.Args[1].(type) {
		case x.Reg:
			return b >= x.AL && b <= x.R15
		case x.Imm:
			return true
		case nil:
			return i.Op == x.NEG
		}
	}
	return false
}

// Batch adjacent register pushes and pops only when a single translation
// covers the entire stack range. A miss retries from the first instruction.
func (a *emitter) stack(block []insn) (int, bool) {
	push := a.inst.Op == x.PUSH
	n, end := stackGroup(block)
	if n < 2 {
		return 0, false
	}
	if push {
		a.add(8, 23, -8*int64(n))
	} else {
		a.load(8, 0, 32)
	}
	a.translate(n*64, push)
	j := 0
	for k := range block[:end] {
		i := &block[k].inst
		if i.Op == x.RET {
			a.load(12, 10, j*8)
			break
		}
		if i.Op != a.inst.Op {
			a.deadFlags, a.deferFlags = false, false
			a.instruction(i)
			continue
		}
		reg := int(i.Args[0].(x.Reg) - x.RAX)
		if host := liveGPR[reg]; host != 0 {
			if push {
				a.store(host, 10, (n-1-j)*8)
			} else {
				a.load(host, 10, j*8)
			}
		} else if push {
			a.load(12, 0, reg*8)
			a.store(12, 10, (n-1-j)*8)
		} else {
			a.load(12, 10, j*8)
			a.store(12, 0, reg*8)
		}
		j++
	}
	if push {
		a.store(8, 0, 32)
	} else {
		a.add(23, 23, 8*int64(n))
	}
	return end, block[end-1].inst.Op == x.RET
}

// A taken exit still exposes every flag. On the followed path, skip
// packing when the next register-only instruction replaces them all.
func (a *emitter) canDefer(block []insn) bool {
	if len(block) < 3 {
		return false
	}
	switch block[0].inst.Op {
	case x.CMP, x.SUB, x.TEST, x.ADD, x.AND, x.XOR, x.OR:
	default:
		return false
	}
	jump := &block[1]
	rel, ok := jump.inst.Args[0].(x.Rel)
	if !ok || jump.pc+uint64(jump.inst.Len)+uint64(rel) == a.first {
		return false
	}
	switch jump.inst.Op {
	case x.JAE, x.JA, x.JBE, x.JB:
		if block[0].inst.Op != x.CMP && block[0].inst.Op != x.SUB {
			return false
		}
	case x.JE, x.JNE, x.JG, x.JGE, x.JL, x.JLE, x.JNS, x.JS, x.JO, x.JNO:
	default:
		return false
	}
	return overwriteFlags(&block[2].inst)
}

func (a *emitter) emit(block []insn, concurrent bool) ([]byte, int) {
	*a = emitter{hot: a.hot, sides: a.sides[:0], fixups: a.fixups[:0], targets: a.targets, entry: a.entry, faults: a.faults[:0], miss: a.miss[:0], concurrent: concurrent, code: a.code[:0]}
	if len(block) == 0 {
		return a.code, 0
	}
	a.first = block[0].pc
	if a.registerLoop(block) {
		return a.code, a.count
	}
	for k := 0; k < len(block); k++ {
		start := len(a.code)
		mark := len(a.faults)
		a.pc, a.inst = block[k].pc, &block[k].inst
		a.next = a.pc + uint64(a.inst.Len)
		a.more = k+1 < len(block)
		rel, relative := a.inst.Args[0].(x.Rel)
		a.follow = a.more && relative && block[k+1].pc == a.next+uint64(rel)
		a.deadFlags = a.more && overwriteFlags(&block[k+1].inst)
		a.prev, a.nzcv = a.nzcv, 0
		a.deferFlags = a.canDefer(block[k:])
		if !concurrent && (a.inst.Op == x.POP || a.inst.Op == x.PUSH) {
			if n, ret := a.stack(block[k:]); n > 0 {
				k += n - 1
				a.count += n
				a.nzcv = 0
				if ret {
					a.finish(a.count)
					a.exits()
					return a.code, a.count
				}
				continue
			}
		}
		if !concurrent && a.count >= a.frame.end && a.inst.MemBytes != 0 && a.more {
			a.group(block[k:])
		}
		ok, stop := a.instruction(a.inst)
		if !ok {
			a.code = a.code[:start]
			a.faults = a.faults[:mark]
			break
		}
		a.count++
		if stop {
			a.finish(a.count)
			a.exits()
			return a.code, a.count
		}
	}
	if a.count > 0 {
		last := &block[a.count-1]
		next := last.pc + uint64(last.inst.Len)
		if a.count < len(block) {
			next = block[a.count].pc
		}
		a.link(next, a.count)
		a.imm(12, next)
		a.finish(a.count)
	}
	a.exits()
	return a.code, a.count
}
