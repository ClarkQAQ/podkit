package jit

import (
	"encoding/binary"
	"math/bits"
	"unsafe"

	"github.com/ClarkQAQ/podkit/internal/memory"
)

// X6 reserves eleven bits for the budget and one for exhaustion. The
// entry stub refills it at block boundaries without spilling guest state.
const (
	maxRun       = 1 << 14
	nativeWindow = 1<<11 - maxInstructions
)

func flushAlias(rw, rx, size uintptr)

func flushCode(start, end uintptr) { flushAlias(start, start, end-start) }

// The entry stub keeps the most frequently used guest registers and the entire
// SIMD bank resident across chained blocks. X0 points to CPU, X4 to the TLB,
// X6 counts instructions and blocks, X8 caches the stack's TLB slot.
// X1,X2,X3,X5 are temporaries. X18, X28-X30 and the host SP are never allocated.
var hostReg = [32]uint32{
	0: 9, 1: 10, 2: 11, 3: 12, 4: 13, 5: 14, 6: 15, 7: 16, 12: 17,
	13: 19, 19: 20, 20: 21, 21: 22, 22: 23, 23: 7, 25: 27, 29: 24, 30: 25, 31: 26,
}

type armMiss struct {
	pc             uint16
	tag, span      uint16
	count, address uint8
	request        uint16
}

// Each permission has its own inverted page tag and host address bias.
// A zero tag can never match, including for guest page zero.
func (t *tlb) update(page, ptr uint64, write bool, m Memory) {
	p := &t.pages[page&255]
	base := page * pageSize
	if write {
		// A write fault can detach a COW page. Other load sites may
		// still remember the old host address, even after TLB eviction.
		if s, ok := m.(*memory.Space); !ok {
			clear(t.loads[:])
		} else if s.Version != t.version {
			clear(t.loads[:])
			t.version = s.Version
		}
		p.write, p.extra = ^page, ptr-base
		ptr = uint64(m.Pointer(base, pageSize, false))
		if ptr == 0 {
			p.tag, p.read = 0, 0
			return
		}
	}
	p.tag, p.read = ^page, ptr-base
	if !write {
		if s, ok := m.(*memory.Space); ok && s.Traps == nil {
			t.prefetch(s, page)
		}
	}
}

// Loading an ELF image often walks neighbouring pages. Fill empty read
// slots without faulting pages in, installing write access or evicting a hit.
func (t *tlb) prefetch(s *memory.Space, page uint64) {
	const count = 8
	start := page &^ (count - 1)
	for i := start; i < start+count; i++ {
		slot := &t.pages[i&255]
		if slot.tag != 0 {
			continue
		}
		p := s.PageAt(i * pageSize)
		if p == nil || p.Prot&memory.Read == 0 || p.Shared || p.Data == nil {
			continue
		}
		slot.tag, slot.read = ^i, uint64(uintptr(unsafe.Pointer(p.Data)))-i*pageSize
	}
}

type armBranch struct {
	pc   uint64
	cond uint32
	at   uint16
	n    uint16
}

type armPending struct {
	pc  uint64
	off int
}

const maxExits = 5

type archCompiler struct {
	pending   [maxExits + 2]armPending // side exits and a final two-way branch
	npend     int
	visited   [pageSize / 4 / 64]uint64
	start     uint64
	foldUntil uint64
	exits     [maxExits]armBranch
	nexits    int
	misses    [maxInstructions]armMiss
	nmiss     int
	groupBase uint32 // host register whose translated address is held in X5
	groupBias uint32 // first byte covered by the translation, relative to groupBase
}

// Cache the last matching translation and indirect target by instruction
// site. Each hit must still match the complete virtual page or guest PC.
const hintCount = 128

type archTLB struct {
	loads    [hintCount]struct{ tag, bias uint64 }
	branches [hintCount]cachedBlock
	version  uint64
}

func (t *archTLB) invalidateHints() {
	clear(t.loads[:])
	clear(t.branches[:])
	t.version = 0
}

// Scaled LDR/STR offsets from X4. Both kinds of hints occupy two words.
func hintOffset(base uintptr, pc uint64) uint32 {
	return uint32(base/8) + 2*uint32((pc>>2^pc>>13)&(hintCount-1))
}

type archCache struct{}

func PrepareCache(string) func() Cache { return func() Cache { return Cache{} } }
func (*archCache) attach(*tlb)         {}
func (*archCache) saveProfile()        {}

func (b *compiler) begin(_ *Engine) { b.start = b.pc }

func (b *compiler) src(g, r uint32, sp bool) uint32 {
	if g == 31 && !sp {
		return 31
	}
	if mapped := hostReg[g]; mapped != 0 {
		return mapped
	}
	if r == 5 {
		b.groupBase = 0
	}
	b.word(0xf9400000 | g<<10 | r)
	return r
}

func dst(g uint32, sp bool) uint32 {
	if g == 31 && !sp {
		return 31
	}
	if mapped := hostReg[g]; mapped != 0 {
		return mapped
	}
	return 1
}

func (b *compiler) save(g, r uint32) {
	if r == b.groupBase {
		b.groupBase = 0
	}
	if r == 1 {
		b.word(0xf9000000 | g<<10 | 1)
	}
}

func (b *compiler) imm(r uint32, v uint64) {
	shift := uint32(bits.TrailingZeros64(v)/16) & 3
	v >>= 16 * shift
	b.word(0xd2800000 | shift<<21 | uint32(v&65535)<<5 | r)
	for shift++; v>>16 != 0; shift++ {
		v >>= 16
		if v&65535 != 0 {
			b.word(0xf2800000 | shift<<21 | uint32(v&65535)<<5 | r)
		}
	}
}

func (b *compiler) patch(off int, op uint32) {
	binary.LittleEndian.PutUint32(b.code[off:], op|uint32(len(b.code)-off)<<3)
}

func (b *compiler) retire(n int) {
	if n != 0 {
		// One addition counts blocks in bits 12+ and debits the biased
		// instruction budget in bits 0..11. Bit 11 remains set while in budget.
		b.word(0x910000c6 | uint32(4096-n)<<10)
	}
}

func (b *compiler) exit(pc uint64, count int) {
	b.retire(count)
	if count == maxInstructions || pc&(pageSize-1) == 0 {
		b.chain(pc, false)
	} else {
		b.imm(1, pc+1)
		b.word(0xd65f03c0)
	}
	b.slowPaths()
}

// A page owns its translations for the lifetime of the arena. A static jump
// outside it must still check the active address space's dispatch table.
func (b *compiler) local(pc uint64) bool {
	if b.page == nil || pc>>12 != b.start>>12 {
		return false
	}
	idx := uint16(pc&(pageSize-1)) >> 2
	if pc != b.start {
		off := b.page.offsets[idx]
		if off == 0 {
			if b.page.links == nil {
				b.page.links = make(map[uint16][]int)
			}
			b.page.links[idx] = append(b.page.links[idx], b.base+len(b.code))
			b.word(0x36580046) // TBZ X6,#11,return
			b.word(0xd503201f) // NOP, patched once the target exists
		} else if off != ^uint32(0) {
			b.jump(int(off) - 1)
		}
	} else {
		b.jump(b.base)
	}
	b.imm(1, pc+1)
	b.word(0xd65f03c0)
	return true
}

func (b *compiler) jump(target int) {
	delta := target - (b.base + len(b.code))
	if delta >= -32768 && delta < 32768 {
		b.word(0x37580006 | (uint32(delta/4)&0x3fff)<<5)
	} else {
		b.word(0x36580046) // TBZ X6,#11,return
		b.word(0x14000000 | uint32(delta/4-1)&0x3ffffff)
	}
}

// Chaining never changes NZCV. A key mismatch, exhausted budget, or cached
// interpreter fallback returns to invoke with the next PC plus one in X1.
func (b *compiler) chain(pc uint64, dynamic bool) {
	var slot, extra uint32
	if dynamic {
		slot = hintOffset(unsafe.Offsetof(tlb{}.branches), b.pc)
		b.word(0xf9400082 | slot<<10)     // LDR X2,key
		b.word(0xf9400085 | (slot+1)<<10) // LDR X5,entry
		b.word(0xca010042)                // EOR X2,X2,X1
		b.word(0xb50000a2)                // CBNZ X2,lookup
		b.word(0x36580066)                // TBZ X6,#11,return
		b.word(0xb4000045)                // CBZ X5,return (also covers a wrapped PC+1)
		b.word(0xd61f00a0)                // BR X5
		b.word(0xd65f03c0)
		// For an aligned PC, adding one leaves the lookup bits intact.
		b.word(0xca413822) // EOR X2,X1,X1,LSR #14
		b.word(0xd3423c42) // UBFX X2,X2,#2,#14
		extra = 2 << 5     // Skip both stores on a miss or exhausted budget.
	} else {
		if b.local(pc) {
			return
		}
		if b.page != nil && b.page.pageID != 0 {
			b.pending[b.npend] = armPending{pc, b.base + len(b.code)}
			b.npend++
			b.word(0x14000004) // Unpatched branches skip to the dispatch lookup.
			b.word(0)
			b.word(0)
			b.word(0)
		}
		slot := (pc>>2 ^ pc>>16) & (fastSize - 1)
		b.imm(1, pc+1)
		b.imm(2, slot)
	}
	b.word(0xf9500c83)         // LDR X3,[X4,#8216]
	b.word(0x8b021062)         // ADD X2,X3,X2,LSL #4
	b.word(0x365800c6 + extra) // TBZ X6,#11,return
	b.word(0xa9401443)         // LDP X3,X5,[X2]
	b.word(0xca010063)         // EOR X3,X3,X1
	b.word(0xb5000063 + extra) // CBNZ X3,return
	b.word(0xb4000045 + extra) // CBZ X5,return
	if dynamic {
		b.word(0xf9000081 | slot<<10)     // STR X1,key
		b.word(0xf9000085 | (slot+1)<<10) // STR X5,entry
	}
	b.word(0xd61f00a0) // BR X5
	b.word(0xd65f03c0)
}

func (b *compiler) inlineTarget(off uint64, direct bool) bool {
	v := b.page.visits
	return b.page.pageID != 0 && (direct || v != nil && int(v[off])*3 > int(v[b.start%pageSize/4]))
}

func (b *compiler) branch(op uint32) bool {
	var cond uint32
	var delta uint64
	switch {
	case op&0x7c000000 == 0x14000000:
		if op>>31 != 0 {
			b.imm(hostReg[30], b.pc+4)
			b.save(30, hostReg[30])
		}
		target := b.pc + displacement(op, 26)*4
		if b.trace(target, true) {
			b.pc = target - 4
			b.extend = true
			return true
		}
		b.retire(b.n + 1)
		b.chain(target, false)
		b.slowPaths()
		return true
	case op&0xfffffc1f == 0xd61f0000 || op&0xfffffc1f == 0xd63f0000 || op&0xfffffc1f == 0xd65f0000:
		src := b.src(op>>5&31, 1, false)
		if src == 31 {
			b.imm(1, 1)
		} else {
			b.word(0x91000401 | src<<5) // Capture target+1 before BLR writes LR.
		}
		if op>>21&3 == 1 {
			b.imm(hostReg[30], b.pc+4)
		}
		b.retire(b.n + 1)
		b.chain(0, true)
		b.slowPaths()
		return true
	case op&0xff000010 == 0x54000000:
		cond = 0x54000000 | op&15
		delta = displacement(op>>5, 19) * 4
	case op&0x7e000000 == 0x34000000:
		cond = op&0xff000000 | b.src(op&31, 1, false)
		delta = displacement(op>>5, 19) * 4
	case op&0x7e000000 == 0x36000000:
		cond = op&0xfff80000 | b.src(op&31, 1, false)
		delta = displacement(op>>5, 14) * 4
	default:
		return false
	}
	target := b.pc + delta
	if target == b.start && b.registerLoop(op, cond) {
		return true
	}
	// Conditional branches retain a side exit with the prefix's count.
	// Follow an observed hot target by emitting the opposite condition.
	redirect := b.nexits < len(b.exits) && (cond&0xff000000 != 0x54000000 || cond&15 < 14) && b.trace(target, false)
	if redirect {
		if cond&0xff000000 == 0x54000000 {
			cond ^= 1
		} else {
			cond ^= 1 << 24
		}
		target, b.pc = b.pc+4, target-4
	}
	if redirect || b.nexits < len(b.exits) && b.n+1 < maxInstructions && b.pc%pageSize != pageSize-4 &&
		b.page != nil && b.page.offsets[(b.pc%pageSize)/4+1] == 0 {
		b.exits[b.nexits] = armBranch{target, cond, uint16(len(b.code)), uint16(b.n + 1)}
		b.nexits++
		b.word(0)
		b.extend = true
		return true
	}
	b.retire(b.n + 1)
	off := len(b.code)
	b.word(0)
	b.chain(b.pc+4, false)
	b.patch(off, cond)
	b.chain(target, false)
	b.slowPaths()
	return true
}

func (b *compiler) emit(op uint32) bool {
	if op&0xff600000 == 0x9b200000 && b.page != nil && b.pc >= b.foldUntil && b.n+16 <= maxInstructions && b.fold() {
		return true
	}
	rd, rn, rm := op&31, op>>5&31, op>>16&31
	w := op>>31 == 0
	switch {
	case op&0xffc00000 == 0xf9800000 || op&0xff000000 == 0xd8000000: // PRFM
		return true
	case op&0xfffff0ff == 0xd50330bf: // DMB
		b.word(op)
		return true
	case op&0x3f207c00 == 0x08007c00: // Single-register exclusive or ordered access
		return b.exclusive(op)
	case op&0xfffff01f == 0xd503201f || op&0xfffffc1f == 0xd503241f:
		return true
	case op&0xffffffe0 == 0xd53bd040 || op&0xffffffe0 == 0xd53b4400:
		offset := tlsOffset
		if op&0xffffffe0 == 0xd53b4400 {
			offset += 8
		}
		d := dst(rd, false)
		b.word(0xf9400000 | offset/8<<10 | d)
		b.save(rd, d)
		return true
	case op&0xffffffe0 == 0xd53b00e0:
		d := dst(rd, false)
		b.imm(d, 4)
		b.save(rd, d)
		return true
	case op&0xffffffe0 == 0xd53b4200 || op&0xffffffe0 == 0xd53b4420: // NZCV, FPSR
		d := dst(rd, false)
		b.word(op&^31 | d)
		b.save(rd, d)
		return true
	case op&0xffffffe0 == 0xd51b4200 || op&0xffffffe0 == 0xd51b4420:
		b.word(op&^31 | b.src(rd, 1, false))
		return true
	case op&0xffffffe0 == 0xd50b7420: // DC ZVA
		b.word(0x927ae401 | b.src(rd, 1, false)<<5)
		b.translate(1, 256+64, true)
		b.word(0x8b0100a5)
		for i := range uint32(4) {
			b.word(0xa9007cbf | i<<16)
		}
		return true
	case op&0x1f000000 == 0x10000000:
		d := dst(rd, false)
		b.imm(d, b.adr(op))
		b.save(rd, d)
		return true
	case op&0x1f800000 == 0x12800000:
		if op>>29&3 == 1 || w && op>>22&1 != 0 {
			return false
		}
		d := dst(rd, false)
		if op>>29&3 == 3 && d == 1 {
			b.src(rd, 1, false)
		}
		b.word(op&^31 | d)
		b.save(rd, d)
		return true
	case op&0x3fe00410 == 0x3a400000:
		a := b.src(rn, 2, false)
		if op>>11&1 == 0 {
			op = op&^(31<<16) | b.src(rm, 3, false)<<16
		}
		b.word(op&^(31<<5) | a<<5)
		return true
	}
	f, ok := integerForm(op)
	if !ok {
		return b.floating(op)
	}
	if f.useA {
		op = op&^(31<<10) | b.src(op>>10&31, 5, false)<<10
	}
	a := b.src(rn, 2, f.srcSP)
	if f.useM {
		op = op&^(31<<16) | b.src(rm, 3, false)<<16
	}
	d := dst(rd, f.dstSP)
	if f.old && d == 1 {
		b.src(rd, 1, false)
	}
	b.word(op&^1023 | a<<5 | d)
	b.save(rd, d)
	return true
}

type operandForm struct{ srcSP, dstSP, useM, useA, old bool }

// Register-only operations can run unchanged once every operand has a host register.
func integerForm(op uint32) (f operandForm, ok bool) {
	w, set := op>>31 == 0, op>>29&1 != 0
	switch {
	case op&0x1f800000 == 0x11000000:
		f.srcSP, f.dstSP = true, !set
	case op&0x1f200000 == 0x0b000000:
		if op>>22&3 == 3 || w && op>>15&1 != 0 {
			return f, false
		}
		f.useM = true
	case op&0x1fe00000 == 0x0b200000:
		if op>>10&7 > 4 {
			return f, false
		}
		f.srcSP, f.dstSP, f.useM = true, !set, true
	case op&0x1f000000 == 0x0a000000:
		if w && op>>15&1 != 0 {
			return f, false
		}
		f.useM = true
	case op&0x1f800000 == 0x12000000:
		s := op >> 10 & 63
		l := bits.Len32(op>>22&1<<6|^s&63) - 1
		if l < 1 || w && l > 5 || s&((1<<l)-1) == (1<<l)-1 {
			return f, false
		}
		f.dstSP = op>>29&3 != 3
	case op&0x1f800000 == 0x13000000:
		if op>>29&3 == 3 || op>>22&1 != op>>31 || w && op&0x208000 != 0 {
			return f, false
		}
		f.old = op>>29&3 == 1
	case op&0x7fa00000 == 0x13800000:
		if op>>22&1 != op>>31 || w && op>>15&1 != 0 {
			return f, false
		}
		f.useM = true
	case op&0x3fe00800 == 0x1a800000 || op&0x1fe0fc00 == 0x1a000000:
		f.useM = true
	case op&0x7fe00000 == 0x1ac00000:
		switch op >> 10 & 63 {
		case 2, 3, 8, 9, 10, 11:
			f.useM = true
		default:
			return f, false
		}
	case op&0x7fff0000 == 0x5ac00000:
		n := op >> 10 & 63
		if n > 5 || w && n == 3 {
			return f, false
		}
	case op&0x7fe00000 == 0x1b000000 || op&0xff600000 == 0x9b200000:
		f.useA = true
		f.useM = true
	case op&0xff60fc00 == 0x9b407c00:
		f.useM = true
	default:
		return f, false
	}
	return f, true
}

// Only emit architecturally valid base FP/AdvSIMD encodings. General-purpose
// register operands must be remapped even when a vector lane is the destination.
func (b *compiler) floating(op uint32) bool {
	switch op & 0xfffffc00 {
	case 0x9eaf0000, 0x9e670000, 0x1e270000:
		b.word(op&^(31<<5) | b.src(op>>5&31, 2, false)<<5)
		return true
	case 0x9eae0000, 0x9e660000, 0x1e260000:
		r := dst(op&31, false)
		b.word(op&^31 | r)
		b.save(op&31, r)
		return true
	}
	switch op & 0x7fbffc00 {
	case 0x1e220000, 0x1e230000:
		b.word(op&^(31<<5) | b.src(op>>5&31, 2, false)<<5)
		return true
	case 0x1e380000, 0x1e390000:
		r := dst(op&31, false)
		b.word(op&^31 | r)
		b.save(op&31, r)
		return true
	}
	switch {
	case op&0xffa00000 == 0x1f000000: // FMADD, FMSUB, FNMADD, FNMSUB
	case op&0xffa00c00 == 0x1e200c00 || op&0xffa00c00 == 0x1e200400: // FCSEL, FCCMP
	case op&0xffa00c00 == 0x1e200800 && op>>12&15 <= 8:
	case op&0xffa0fc0f == 0x1e202000 || op&0xffbffc0f == 0x1e202008:
	case op&0xffa01fe0 == 0x1e201000:
	case op&0xffbe7c00 == 0x1e204000: // FMOV, FABS, FNEG, FSQRT
	case op&0xfffffc00 == 0x1e624000 || op&0xfffffc00 == 0x1e22c000:
	case op&0x9f20fc00 == 0x0e201c00: // AND, ORR, EOR, BSL, BIT, BIF
	case op&0xbff8fc00 == 0x0f000400 || op&0xbff8fc00 == 0x0f00e400 || op&0xfff8fc00 == 0x6f00e400:
	case op&0xdf20fc00 == 0x5e202c00 || op&0xdf20fc00 == 0x5e200c00: // QSUB/QADD scalar
	case op&0xbfe0fc00 == 0x0e000c00: // DUP Vd,Rn
		imm := op >> 16 & 31
		if imm&15 == 0 || imm&7 == 0 && op>>30&1 == 0 {
			return false
		}
		b.word(op&^(31<<5) | b.src(op>>5&31, 2, false)<<5)
		return true
	case op&0xffe0fc00 == 0x4e003c00 && op>>16&15 == 8:
		r := dst(op&31, false)
		b.word(op&^31 | r)
		b.save(op&31, r)
		return true
	default:
		return false
	}
	b.word(op)
	return true
}

func (b *compiler) memory(a access) {
	if !a.indexed && !a.literal && b.groupAccess(a) {
		return
	}
	var addr uint32
	if a.literal {
		b.imm(1, a.offset)
		addr = 1
	} else {
		addr = b.src(a.rn, 1, true)
		if a.indexed {
			rm := b.src(a.rm, 2, false)
			b.word(0x8b200001 | rm<<16 | a.extend<<13 | a.scale<<10 | addr<<5)
			addr = 1
		} else if !a.post && a.offset != 0 {
			b.offset(1, addr, a.offset)
			addr = 1
		}
	}
	b.translate(addr, a.request(), false)
	if a.update && addr != 1 && a.kind != 0 && !a.vector && (a.rt == a.rn || a.pair && a.rt2 == a.rn) {
		b.word(0xaa0003e1 | addr<<16)
		addr = 1
	}
	if a.pair {
		b.word(0x8b0000a5 | addr<<16)
		b.accessPair(a, 0)
	} else {
		b.accessReg(a, 0x382068a0|addr<<16)
	}
	if a.update {
		d := dst(a.rn, true)
		if a.post && a.offset != 0 {
			b.offset(d, addr, a.offset)
		} else if d != addr {
			b.word(0xaa0003e0 | addr<<16 | d)
		}
		b.save(a.rn, d)
	}
}

// Reuse X5 across accesses to a frame or adjacent fields. Widen the first
// page check before the group executes, preserving the original state
// when its range crosses a page and the interpreter must handle the access.
func (b *compiler) groupAccess(a access) bool {
	base := hostReg[a.rn]
	if base == 0 || a.rn != 31 && (a.update || a.offset == 0) {
		return false
	}
	off := a.offset
	if a.update {
		off = 0
	}
	if off > 255-uint64(a.bytes()) || off&((1<<a.size)-1) != 0 {
		return false
	}
	offset := uint32(off)
	accessType := a.request() & 256

	pre := a.update && !a.post
	if !a.update && b.groupBase == base && b.groupBias == 0 &&
		offset+a.bytes() <= uint32(b.misses[b.nmiss-1].request)&255 &&
		uint32(b.misses[b.nmiss-1].request)&256 != accessType {
		// The previous span check covers this field. The new access
		// still needs its own permission and ends the checked group.
		if a.rn == 31 {
			accessType |= stackSlot
		}
		b.translate(base, accessType|(offset+a.bytes()), true)
		b.word(0x8b0000a5 | base<<16)
	} else if !pre && b.groupBase == base && offset >= b.groupBias && b.groupBias&((1<<a.size)-1) == 0 &&
		uint32(b.misses[b.nmiss-1].request)&256 == accessType {
		offset -= b.groupBias
		m := &b.misses[b.nmiss-1]
		if width := offset + a.bytes(); width > uint32(m.request)&255 {
			m.request = m.request&^255 | uint16(width)
		}
	} else {
		if !a.pair && off == 0 {
			return false
		}
		addr := base
		b.groupBias = 0
		// A pair may access the next page even though the frame starts
		// in the previous one. Translate from the first touched byte.
		if a.pair && offset != 0 {
			b.groupBias, offset = offset, 0
		}
		if b.groupBias != 0 || pre {
			b.offset(1, base, a.offset)
			addr = 1
		}
		if a.rn == 31 {
			accessType |= stackSlot
		}
		b.translate(addr, accessType|(offset+a.bytes()), false)
		b.word(0x8b0000a5 | addr<<16)
		b.groupBase = base
	}
	index := offset >> a.size
	if a.pair {
		b.accessPair(a, index)
	} else {
		b.accessReg(a, 0x390000a0|index<<10)
	}
	if pre {
		b.word(0xaa0103e0 | base)
	} else if a.post {
		b.offset(base, base, a.offset)
		b.groupBase = 0
	} else if a.kind != 0 && !a.vector && a.rn != 31 && (a.rn == a.rt || a.pair && a.rn == a.rt2) {
		b.groupBase = 0
	}
	return true
}

// The stack usually remains on one page across many blocks. Try the last
// slot first and recompute its index on a tag mismatch.
const (
	stackSlot = 1 << 9
	loadHint  = 1 << 10
)

func (b *compiler) probe(addr, request, slot uint32, hash bool) {
	if hash {
		b.word(0xd34c4c02 | addr<<5) // UBFX X2,Xaddr,#12,#8
		b.word(0x8b021480 | slot)    // ADD Xslot,X4,X2,LSL #5
	}
	// LDP X3,X5,[Xslot] for reads, [Xslot,#16] for writes.
	b.word(0xa9401403 | slot<<5 | (request&256)<<8)
	b.word(0xca603063 | addr<<16) // EON X3,X3,Xaddr,LSR #12
}

func (b *compiler) translate(addr, request uint32, aligned bool) {
	b.groupBase = 0
	if request&stackSlot != 0 {
		b.probe(addr, request, 8, false)
	} else if request <= 8 {
		// Independent loads avoid waiting for a computed TLB index.
		slot := hintOffset(unsafe.Offsetof(tlb{}.loads), b.pc)
		b.word(0xf9400083 | slot<<10)
		b.word(0xf9400085 | (slot+1)<<10)
		b.word(0xca603063 | addr<<16)
		request |= loadHint
	} else {
		b.probe(addr, request, 2, true)
	}
	fix := &b.misses[b.nmiss]
	b.nmiss++
	*fix = armMiss{pc: uint16(b.pc % pageSize), tag: uint16(len(b.code)), count: uint8(b.n), request: uint16(request), address: uint8(addr)}
	b.word(0)
	if request&255 > 1 && !aligned {
		fix.span = uint16(len(b.code))
		b.word(0)                    // ADD X3,Xaddr,#span-1 once adjacent accesses are known
		b.word(0xca030003 | addr<<5) // EOR X3,Xaddr,X3
		b.word(0)                    // TBNZ X3,#12,miss
	}
}

func (b *compiler) offset(d, r uint32, off uint64) {
	switch {
	case off <= 4095:
		b.word(0x91000000 | r<<5 | uint32(off)<<10 | d)
	case -off <= 4095:
		b.word(0xd1000000 | r<<5 | uint32(-off)<<10 | d)
	default:
		b.imm(2, off)
		b.word(0x8b020000 | r<<5 | d)
	}
}

func (b *compiler) accessPair(a access, index uint32) {
	op := uint32(0x290000a0) | index<<15
	if a.kind != 0 {
		op |= 1 << 22
	}
	if a.vector {
		op |= 1<<26 | (a.size-2)<<30
	} else if a.kind == 2 {
		op |= 1 << 30 // LDPSW
	} else {
		op |= (a.size - 2) << 31
	}
	if a.kind != 0 && a.rt == a.rt2 {
		// Duplicate destinations are constrained-unpredictable in hardware.
		b.accessReg(a, 0x390000a0|(index+1)<<10)
		return
	}
	if a.vector {
		b.word(op | a.rt2<<10 | a.rt)
	} else if a.kind == 0 {
		b.word(op | b.src(a.rt2, 3, false)<<10 | b.src(a.rt, 2, false))
	} else {
		lo, hi := dst(a.rt, false), dst(a.rt2, false)
		if lo == 1 {
			lo = 2
		}
		if hi == 1 {
			hi = 3
		}
		b.word(op | hi<<10 | lo)
		if lo == 2 {
			b.word(0xf9000002 | a.rt<<10)
		}
		if hi == 3 {
			b.word(0xf9000003 | a.rt2<<10)
		}
	}
}

func (b *compiler) accessReg(a access, op uint32) {
	reg := a.rt
	op |= a.size<<30 | a.kind<<22
	if a.vector {
		op |= 1 << 26
		if a.size == 4 {
			op |= 1 << 23
		}
		b.word(op | reg)
	} else if a.kind == 0 {
		b.word(op | b.src(reg, 3, false))
	} else {
		d := dst(reg, false)
		if d == 1 {
			b.word(op | 3)
			b.word(0xf9000003 | reg<<10)
		} else {
			b.word(op | d)
		}
	}
}

func (b *compiler) slowPaths() {
	for _, e := range b.exits[:b.nexits] {
		b.patch(int(e.at), e.cond)
		b.retire(int(e.n))
		b.chain(e.pc, false)
	}
	for _, m := range b.misses[:b.nmiss] {
		b.patch(int(m.tag), 0xb5000003)
		if m.request&loadHint != 0 {
			pc := b.start&^(pageSize-1) + uint64(m.pc)
			slot := hintOffset(unsafe.Offsetof(tlb{}.loads), pc)
			addr := uint32(m.address)
			// Retain the indexed slot's own tag and bias as a pair.
			b.word(0xd34c4c02 | addr<<5)
			b.word(0x8b021482)
			b.word(0xa9401443)
			b.word(0xf9000083 | slot<<10)
			b.word(0xf9000085 | (slot+1)<<10)
			b.word(0xca603063 | addr<<16)
		} else if m.request&stackSlot != 0 {
			b.probe(uint32(m.address), uint32(m.request), 8, true)
		}
		if m.request&(stackSlot|loadHint) != 0 {
			// Retry at the span check if the indexed slot matched.
			back := uint32(int(m.tag) + 4 - len(b.code))
			b.word(0xb4000003 | (back&0x1fffff)<<3) // CBZ X3
		}
		if m.span != 0 {
			width := uint32(m.request) & 255
			binary.LittleEndian.PutUint32(b.code[m.span:], 0x91000003|uint32(m.address)<<5|(width-1)<<10)
			b.patch(int(m.span)+8, 0x37600003)
		}
		b.imm(2, uint64(m.request)&^(stackSlot|loadHint))
		b.word(0xf9100082)
		b.word(0xf9100480 | uint32(m.address))
		b.retire(int(m.count))
		b.imm(1, (b.start&^(pageSize-1))+uint64(m.pc)+1)
		b.word(0xd65f03c0)
	}
}

// A cross-page link is usable only if this address space has verified the
// same target bytes in the current arena. A different image at the same
// guest PC falls through to the regular dispatch table.
func (e *Engine) patchFar(at, target int, p *codePage) {
	id := uint32(p.pageID - 1)
	var patch [16]byte
	binary.LittleEndian.PutUint32(patch[:], 0xf9400082|(validOffset/8+id/64)<<10) // LDR X2,[X4,#valid+8*word]
	binary.LittleEndian.PutUint32(patch[4:], 0x36580066)                          // TBZ X6,#11,dispatch
	binary.LittleEndian.PutUint32(patch[8:], 0x36000042|(id&31)<<19|(id&32)<<26)  // TBZ X2,#bit,dispatch
	binary.LittleEndian.PutUint32(patch[12:], 0x14000000|uint32((target-at-12)/4)&0x3ffffff)
	e.patch(at, patch[:])
}

func (b *compiler) link(e *Engine, pc uint64) {
	if b.page != nil && b.page.pageID != 0 {
		for _, at := range e.pending[pc] {
			e.patchFar(at, b.base, b.page)
		}
		delete(e.pending, pc)
		for _, p := range b.pending[:b.npend] {
			target := e.dispatch.pages[p.pc&^(pageSize-1)]
			if target != nil && target.pageID != 0 {
				off := target.offsets[(p.pc%pageSize)/4]
				if off != 0 && off != ^uint32(0) {
					e.patchFar(p.off, int(off-1), target)
					continue
				}
			}
			if e.pending == nil {
				e.pending = map[uint64][]int{}
			}
			e.pending[p.pc] = append(e.pending[p.pc], p.off)
		}
	}

	if b.page == nil || b.page.links == nil {
		return
	}
	idx := uint16(pc&(pageSize-1)) >> 2
	for _, at := range b.page.links[idx] {
		var patch [8]byte
		j := compiler{base: at, code: patch[:0]}
		j.jump(b.base)
		if !e.patch(at, j.code) {
			break
		}
	}
	delete(b.page.links, idx)
}

// Fall back before any architectural changes, without filling the TLB.
func (b *compiler) requireZero() {
	at := len(b.code)
	b.word(0)
	b.retire(b.n)
	b.imm(1, b.pc+1)
	b.word(0xd65f03c0)
	b.patch(at, 0xb4000003) // CBZ X3
}

// Keep a guest reservation in CPU across block, scheduler and interpreter
// transitions. Use a fresh native exclusive pair only to validate and publish
// the final store, since the host can lose its monitor at any transition.
func (b *compiler) exclusive(op uint32) bool {
	size, n, t := op>>30, op>>5&31, op&31
	load := op&(1<<22) != 0
	ordered := op&(1<<23) != 0
	rs := op >> 16 & 31
	if (ordered || load) && rs != 31 {
		return false
	}
	addr := b.src(n, 1, true)
	req := uint32(1) << size
	if !load {
		req += 256
	}
	b.translate(addr, req, true)
	if size > 0 {
		// Both the guest and host addresses must be naturally aligned.
		b.word(0xaa050003 | addr<<5) // ORR X3,Xaddr,X5
		b.word(0x92400063 | (size-1)<<10)
		b.requireZero()
	}
	b.word(0x8b0000a5 | addr<<16)
	if load {
		b.word(size<<30 | 0x08dffca3) // LDAR X3,[X5]
		if !ordered {
			b.word(0xf9000000 | 808/8<<10 | addr)         // ExclusiveAddr
			b.word(size<<30 | 0x39000003 | 816>>size<<10) // ExclusiveData
			b.imm(2, 1<<size)
			b.word(0x39000002 | 832<<10) // ExclusiveSize
		}
		d := dst(t, false)
		b.word(0xaa0303e0 | d)
		b.save(t, d)
	} else if ordered {
		b.word(size<<30 | 0x089ffca0 | b.src(t, 3, false))
	} else {
		// Both read and write permissions and a single shared backing are required.
		b.word(0xa9400c42) // LDP X2,X3,[X2]
		b.word(0xca603042 | addr<<16)
		b.word(0x8b000063 | addr<<16)
		b.word(0xca050063)
		b.word(0xaa020063)
		b.requireZero()
		b.word(0xf9400003 | 808/8<<10) // ExclusiveAddr
		b.word(0xca030003 | addr<<5)
		b.word(0x39400002 | 832<<10) // ExclusiveSize
		b.word(0xd2400042 | (-size&63)<<16)
		b.word(0xaa020063)
		b.requireZero()
		b.word(size<<30 | 0x39400002 | 816>>size<<10)
		r := b.src(t, 3, false)
		b.word(size<<30 | 0x085ffca1) // LDAXR X1,[X5]
		b.word(0xca020021)
		b.word(0xb5000061)                // CBNZ X1,lost
		b.word(size<<30 | 0x0801fca0 | r) // STLXR W1,Xt,[X5]
		b.word(0x14000003)                // B done
		b.word(0xd5033f5f)                // CLREX
		b.imm(1, 1)
		b.word(0x3900001f | 832<<10)
		d := dst(rs, false)
		if d != 1 {
			b.word(0xaa0103e0 | d)
		}
		b.save(rs, d)
	}
	return true
}
