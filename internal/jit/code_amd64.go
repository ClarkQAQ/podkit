package jit

import (
	"encoding/binary"
	"math/bits"
	"unsafe"

	"github.com/ClarkQAQ/podkit/internal/memory"
)

// R11's signed upper half holds the remaining budget minus one.
const maxRun = 1 << 15

func flushCode(start, end uintptr)    {}
func flushAlias(rw, rx, size uintptr) {}

const (
	hintBits  = 8
	hintSlots = 1 << hintBits
)

// Keep separate last-page hints for hot loads and stores. A write may
// detach a private copy, invalidating all cached aliases of the old page.
type archTLB struct {
	hints     [2 * hintSlots]struct{ negBase, ptr uint64 }
	version   uint64
	targets   *[profileLimit]uint64
	hintsUsed bool
}

func (t *archTLB) invalidateHints() {
	if t.hintsUsed {
		clear(t.hints[:])
		t.hintsUsed = false
	}
	t.version = 0
}

// Each slot has independent read/write tags. Within the slot the bias is
// constant, so translation is injective modulo 2^64. The biased page number
// is always odd, including at wraparound, reserving zero for an empty slot.
func (t *tlb) update(page, ptr uint64, write bool, m Memory) {
	index := page & 255
	p := &t.pages[index]
	tag := (page + index + 1) * pageSize
	if write {
		if s, ok := m.(*memory.Space); !ok {
			t.invalidateHints()
		} else if s.Version != t.version {
			t.invalidateHints()
			t.version = s.Version
		}
		p.extra, p.write = tag, ptr
		ptr = uint64(m.Pointer(page*pageSize, pageSize, false))
		if ptr == 0 {
			p.tag, p.read = 0, 0
			return
		}
	}
	p.tag, p.read = tag, ptr
}

// R9 remains a checked host address until another memory access or a
// write to the guest base register. Offsets fit a signed disp8.
type memoryWindow struct {
	rn     uint32
	lo, hi int64
	write  bool
}

type archCompiler struct {
	profile                      *profile
	flagX, resultLive            bool
	hot, indexedHints            bool
	foldUntil                    uint64
	visited                      [pageSize / 4 / 64]uint64
	win                          memoryWindow
	bias                         byte
	flagStart, flagEnd, flagLive int
	flagSub                      bool
	start                        uint64
	stored                       int
	accumulator                  uint32
}

// DI = CPU, SI = TLB. R10/R12/R13 keep X0/X1/X2 across linked blocks.
// R15 carries the signed ALU result, BL carries C and R8B carries V
// plus an explicit N bit for literal flags. AX returns the guest PC.
func (b *compiler) begin(e *Engine) {
	blocks := e.table.blocks
	b.profile = e.profile
	b.start = b.pc
	// Short runs seldom amortize the larger memory instruction sequences.
	b.hot = blocks >= 1<<20 && b.page != nil && b.page.visits != nil
	if p := b.profile; p != nil && p.plan != nil {
		tier := p.plan[b.pc].tier
		b.hot = tier == 2
		// Repeated array accesses reuse a page even in shorter traces.
		b.indexedHints = appendOnly && tier == 1
	}
}

func (b *compiler) link(e *Engine, pc uint64) {
	if p := b.profile; p != nil && p.plan == nil && b.page.pageID != 0 && len(p.blocks) < profileLimit {
		var tier byte
		if b.hot {
			tier = 2
		} else if b.page.visits != nil {
			tier = 1
		}
		p.blocks = append(p.blocks, profileBlock{page: b.page, pc: pc, tier: tier})
		p.dirty = true
	}
	index := uint16(pc % pageSize / 4)
	for _, at := range b.page.links[index] {
		var jump [8]byte
		data := jump[:]
		if appendOnly {
			binary.LittleEndian.PutUint64(data, uint64(b.arena)+uint64(b.base))
		} else {
			data = data[:4]
			binary.LittleEndian.PutUint32(data, uint32(b.base-at-4))
		}
		if !e.patch(at, data) {
			break
		}
	}
	delete(b.page.links, index)
}

func (b *compiler) ins(seq ...byte) { b.code = append(b.code, seq...) }

// Short forward branches are confined to the expansion of one guest op.
func (b *compiler) jump8(op byte) int {
	b.ins(op, 0)
	return len(b.code)
}

func (b *compiler) bind8(next int) { b.code[next-1] = byte(len(b.code) - next) }

func (b *compiler) sized(x bool, seq ...byte) {
	if x {
		b.ins(0x48)
	}
	b.ins(seq...)
}

func (b *compiler) load(r, guest uint32, sp bool) {
	if guest == 31 && !sp {
		b.ins(0x31, 0xc0|byte(r*9))
		return
	}
	if r == 0 && b.stored != 0 && b.stored == len(b.code) && b.accumulator == guest {
		return
	}
	b.regOp(true, 0x8b, r, guest)
}

func (b *compiler) regOp(x bool, op byte, r, guest uint32) {
	if guest < 3 {
		rex := byte(0x41)
		if x {
			rex |= 8
		}
		b.ins(rex, op, 0xc0|byte(r<<3)|[3]byte{2, 4, 5}[guest])
		return
	}
	if x {
		b.ins(0x48)
	}
	if guest < 16 {
		b.ins(op, 0x47|byte(r<<3), byte(guest*8))
		return
	}
	b.ins(op, 0x87|byte(r<<3))
	b.word(guest * 8)
}

func (b *compiler) store(r, guest uint32, sp bool) {
	if guest != 31 || sp {
		if b.win.rn == guest {
			b.win = memoryWindow{}
		}
		before := len(b.code)
		b.regOp(true, 0x89, r, guest)
		if b.flagEnd != 0 && before == b.flagLive {
			b.flagLive = len(b.code)
		}
		if r == 0 {
			b.stored, b.accumulator = len(b.code), guest
		}
	}
}

func (b *compiler) imm(r uint32, v uint64) {
	if v>>32 == 0 {
		b.ins(0xb8 + byte(r))
		b.word(uint32(v))
		return
	}
	b.ins(0x48, 0xb8+byte(r))
	b.code = binary.LittleEndian.AppendUint64(b.code, v)
}

func (b *compiler) retire(count int) {
	// One subtraction decrements the instruction budget in the high half
	// and increments the block count in the low half. JS tests exhaustion.
	b.ins(0x41, 0x81, 0xeb)
	b.word(uint32(count)<<16 - 1)
}

// Link a predicted return or indirect branch only after comparing the full
// guest target. On mismatch AX still holds the actual guest PC.
func (b *compiler) indirect(count int) {
	if p := b.profile; p != nil {
		if p.plan != nil {
			predict := p.targets[p.plan[b.start].index]
			if d := p.plan[predict]; d != nil && predict != 0 {
				b.imm(2, predict)
				b.ins(0x48, 0x39, 0xd0)
				skip := b.jump8(0x75)
				b.retire(count)
				b.checkedJump(d)
				b.ins(0xc3)
				b.bind8(skip)
			}
		} else if b.page.pageID != 0 && len(p.blocks) < profileLimit {
			b.ins(0x48, 0x8b, 0x96)
			b.word(uint32(unsafe.Offsetof(tlb{}.targets)))
			b.ins(0x48, 0x89, 0x82)
			b.word(uint32(len(p.blocks) * 8))
		}
	}
	b.finish(count)
}

func (b *compiler) checkedJump(target *profileBlock) {
	if target.page == b.page {
		b.ins(0x0f, 0x89) // JNS rel32
	} else {
		id := uint32(target.page.pageID - 1)
		b.ins(0x78, 13, 0xf6, 0x86)
		b.word(validOffset + id/8)
		b.ins(1<<(id%8), 0x0f, 0x85) // JNZ rel32
	}
	target.links = append(target.links, b.base+len(b.code))
	b.word(0)
}

func (b *compiler) finish(count int) {
	// A dynamic branch must match the full guest address, even for a hash hit.
	b.retire(count)
	over := b.jump8(0x78)
	b.ins(0x89, 0xc1, 0xc1, 0xe9, 14, 0x31, 0xc1)
	b.ins(0x81, 0xe1)
	b.word((fastSize - 1) * 4)
	b.ins(0xc1, 0xe1, 2, 0x48, 0x03, 0x8e)
	b.word(8216)
	b.ins(0x48, 0x8b, 0x11, 0x48, 0xff, 0xca, 0x48, 0x39, 0xc2, 0x75, 11)
	b.ins(0x48, 0x8b, 0x51, 8, 0x48, 0x85, 0xd2, 0x74, 2, 0xff, 0xe2)
	b.bind8(over)
	b.ins(0xc3)
}

func (b *compiler) exit(pc uint64, count int) {
	b.retire(count)
	if b.profile != nil && b.profile.plan[pc] != nil {
		b.checkedJump(b.profile.plan[pc])
	} else if b.start/pageSize == pc/pageSize && b.page != nil {
		b.localJump(pc)
	} else {
		b.crossPageJump(pc)
	}
	b.imm(0, pc)
	b.ins(0xc3)
}

func (b *compiler) localJump(pc uint64) {
	index := uint16(pc % pageSize / 4)
	off := b.page.offsets[index]
	if pc == b.start {
		off = uint32(b.base + 1)
	}
	if off == ^uint32(0) {
		return
	}
	if off != 0 {
		b.ins(0x0f, 0x89) // JNS rel32
		b.word(off - 1 - uint32(b.base+len(b.code)+4))
		return
	}

	if b.page.links == nil {
		b.page.links = make(map[uint16][]int)
	}
	if appendOnly {
		// Rosetta caches translated instructions. Patch only the data
		// following JMP [RIP], initially pointing at the local return.
		b.ins(0x78, 14, 0xff, 0x25)
		b.word(0)
		at := b.base + len(b.code)
		b.page.links[index] = append(b.page.links[index], at)
		b.code = binary.LittleEndian.AppendUint64(b.code, uint64(b.arena)+uint64(at+8))
	} else {
		b.ins(0x0f, 0x89)
		b.page.links[index] = append(b.page.links[index], b.base+len(b.code))
		b.word(0)
	}
}

func (b *compiler) crossPageJump(pc uint64) {
	slot := uint32((pc>>2^pc>>16)&(fastSize-1)) * 16
	over := b.jump8(0x78)
	b.ins(0x48, 0x8b, 0x8e)
	b.word(8216)
	if pc+1 < 1<<31 {
		b.ins(0x48, 0x81, 0xb9)
		b.word(slot)
		b.word(uint32(pc + 1))
	} else {
		b.imm(0, pc+1)
		b.ins(0x48, 0x39, 0x81)
		b.word(slot)
	}
	b.ins(0x75, 14, 0x48, 0x8b, 0x91)
	b.word(slot + 8)
	b.ins(0x48, 0x85, 0xd2, 0x74, 2, 0xff, 0xe2)
	b.bind8(over)
}

func (b *compiler) setFlags(v uint32) {
	// A literal can set N and Z together, which no signed result can encode.
	b.ins(0xb3, byte(v>>1&1))                  // BL = C
	b.ins(0x41, 0xb0, byte(v&1|v>>2&2))        // R8B = V | N<<1
	b.ins(0x41, 0xbf, byte(v>>2&1)^1, 0, 0, 0) // R15 = !Z
}

// Drop a previous SETcc sequence only if no instruction has used the
// saved flags or could have exited since. Adjacent conditions test EFLAGS.
func (b *compiler) discardFlags() {
	if b.flagEnd != 0 {
		b.code = append(b.code[:b.flagStart], b.code[b.flagEnd:]...)
		// An old byte offset can now match the wrong RAX value.
		b.stored = 0
		b.flagEnd = 0
	}
}

func (b *compiler) flags(sub, x bool) {
	b.discardFlags()
	b.capture(sub, x)
}

func (b *compiler) capture(sub, x bool) {
	b.flagStart = len(b.code)
	carry := byte(0x92)
	if sub {
		carry++
	}
	// SETO also clears the explicit N bit. Sign-extend only the flag copy
	// so a W destination in EAX stays zero-extended.
	b.ins(0x0f, carry, 0xc3, 0x41, 0x0f, 0x90, 0xc0)
	if x {
		b.ins(0x49, 0x89, 0xc7)
	} else {
		b.ins(0x4c, 0x63, 0xf8)
	}
	b.flagX, b.resultLive = x, true
	b.flagEnd, b.flagSub = len(b.code), sub
	b.flagLive = b.flagEnd
}

func (b *compiler) condition(cc uint32) byte {
	cc &= 15
	if b.flagEnd != 0 && b.flagLive == len(b.code) && cc < 14 && (b.flagSub || cc>>1 != 4) {
		code := [7]byte{4, 2, 8, 0, 7, 13, 15}[cc>>1]
		if cc>>1 == 1 && b.flagSub {
			code = 3
		}
		return code ^ byte(cc&1)
	}
	b.flagEnd = 0
	test := byte(5)
	switch cc >> 1 {
	case 0:
		b.ins(0x4d, 0x85, 0xff)
		test = 4
	case 1:
		b.ins(0x84, 0xdb)
	case 2, 5, 6:
		b.ins(0x4c, 0x89, 0xf9, 0x48, 0xc1, 0xe9, 63)   // ECX = sign(R15)
		b.ins(0x44, 0x89, 0xc2, 0xd1, 0xea, 0x09, 0xd1) // include literal N
		if cc>>1 != 2 {
			b.ins(0x44, 0x31, 0xc1)
			if cc>>1 == 6 {
				b.ins(0x4d, 0x85, 0xff, 0x0f, 0x94, 0xc2, 0x08, 0xd1)
			}
			b.ins(0xf6, 0xc1, 1)
			test = 4
		}
	case 3:
		b.ins(0x41, 0xf6, 0xc0, 1)
	case 4: // HI iff C > Z
		b.ins(0x4d, 0x85, 0xff, 0x0f, 0x94, 0xc1, 0x38, 0xcb)
		test = 7
	default:
		b.ins(0x31, 0xc9)
		return 4
	}
	return test ^ byte(cc&1)
}

// Other traces can also reach this target. Prefer fall-through unless
// it was observed at least two-thirds as often as the trace entry.
func (b *compiler) inlineTarget(off uint64, direct bool) bool {
	v := b.page.visits
	return v != nil && (direct || int(v[off])*3 >= int(v[b.start%pageSize/4])*2)
}

func (b *compiler) branch(op uint32) bool {
	var test byte
	var delta uint64
	switch {
	case op&0x7c000000 == 0x14000000:
		if op>>31 != 0 {
			b.imm(1, b.pc+4)
			b.store(1, 30, false)
		}
		target := b.pc + displacement(op, 26)*4
		if b.trace(target, true) {
			b.pc = target - 4
			b.extend = true
			return true
		}
		b.exit(target, b.n+1)
		return true
	case op&0xfffffc1f == 0xd61f0000 || op&0xfffffc1f == 0xd63f0000 || op&0xfffffc1f == 0xd65f0000:
		b.load(0, op>>5&31, false)
		if op>>21&3 == 1 {
			b.imm(1, b.pc+4)
			b.store(1, 30, false)
		}
		b.indirect(b.n + 1)
		return true
	case op&0xff000010 == 0x54000000:
		test = b.condition(op)
		delta = displacement(op>>5, 19) * 4
	case op&0x7e000000 == 0x34000000:
		b.load(0, op&31, false)
		b.sized(op>>31 != 0, 0x85, 0xc0)
		test = 4 + byte(op>>24&1)
		delta = displacement(op>>5, 19) * 4
	case op&0x7e000000 == 0x36000000:
		b.load(0, op&31, false)
		b.ins(0x48, 0x0f, 0xba, 0xe0, byte(op>>26&32|op>>19&31))
		test = 3 - byte(op>>24&1)
		delta = displacement(op>>5, 14) * 4
	default:
		return false
	}
	target := b.pc + delta
	redirect := b.trace(target, false)
	if redirect {
		test ^= 1
		target, b.pc = b.pc+4, target-4
	}
	if redirect || b.pc%pageSize != pageSize-4 && b.n < maxInstructions-1 && b.page != nil && b.page.offsets[(b.pc%pageSize)/4+1] == 0 {
		// Preserve flags on the side exit. The fall-through copy remains
		// removable if another instruction redefines NZCV before use.
		native := b.resultLive && b.flagEnd != 0 && b.flagLive == len(b.code)
		if native {
			b.discardFlags()
		}
		off := b.jump8(0x70 | (test ^ 1))
		if native {
			b.capture(b.flagSub, b.flagX)
		}
		b.exit(target, b.n+1)
		b.bind8(off)
		b.flagEnd = 0
		if native {
			b.capture(b.flagSub, b.flagX)
		}
		b.extend = true
		return true
	}
	off := b.jump8(0x70 | test)
	b.exit(b.pc+4, b.n+1)
	b.bind8(off)
	b.exit(target, b.n+1)
	return true
}

func (b *compiler) shift(x bool, r, kind, amount uint32) {
	if amount != 0 {
		b.sized(x, 0xc1, [4]byte{0xe0, 0xe8, 0xf8, 0xc8}[kind]|byte(r), byte(amount))
	}
}

func (b *compiler) swapBits(x bool, s uint32, mask uint64) {
	if !x {
		mask &= 0xffffffff
	}
	b.imm(1, mask)
	b.sized(x, 0x89, 0xc2)
	b.shift(x, 0, 1, s)
	b.sized(x, 0x21, 0xc8)
	b.sized(x, 0x21, 0xca)
	b.shift(x, 2, 0, s)
	b.sized(x, 0x09, 0xd0)
}

func (b *compiler) divide(x, signed bool) {
	// AArch64 returns zero for division by zero and wraps MIN / -1.
	// Neither case can be passed to x86 IDIV.
	b.sized(x, 0x85, 0xc9)
	b.ins(0x75, 4, 0x31, 0xc0)
	zero := b.jump8(0xeb)
	if signed {
		b.sized(x, 0x83, 0xf9, 0xff)
		normal := b.jump8(0x75)
		b.sized(x, 0xf7, 0xd8)
		neg := b.jump8(0xeb)
		b.bind8(normal)
		b.sized(x, 0x99)
		b.sized(x, 0xf7, 0xf9)
		b.bind8(neg)
	} else {
		b.ins(0x31, 0xd2)
		b.sized(x, 0xf7, 0xf1)
	}
	b.bind8(zero)
}

func (b *compiler) emit(op uint32) bool {
	if op&0xff600000 == 0x9b200000 && b.page != nil && b.pc >= b.foldUntil && b.n+16 <= maxInstructions && b.fold() {
		return true
	}
	if op&0xffffffe0 == 0xd50b7420 {
		b.memory(access{size: 6, rn: op & 31, zero: true})
		return true
	}
	rd, rn, rm := op&31, op>>5&31, op>>16&31
	x, sub, set := op>>31 != 0, op>>30&1 != 0, op>>29&1 != 0
	width := uint32(32 + 32*(op>>31))
	kind, amount := op>>22&3, op>>10&63
	sp := false
	before := len(b.code)
	preservesFlags := false
	switch {
	case op&0xffc00000 == 0xf9800000 || op&0xff000000 == 0xd8000000: // PRFM
		return true
	case op&0xfffff0ff == 0xd50330bf: // DMB
		b.ins(0x0f, 0xae, 0xf0)
		return true
	case op&0xfffff0ff == 0xd503305f: // CLREX
		b.clearReservation()
		return true
	case op&0x3f207c00 == 0x08007c00:
		return b.exclusive(op)
	case op&0xffffffe0 == 0xd53b00e0: // DCZID_EL0
		b.imm(0, 4)
	case op&0xbfe0fc00 == 0x0e000c00 || op&0x9ff80c00 == 0x0f000400:
		b.flagEnd = 0
		return b.broadcast(op)
	case op == 0xd503201f || op&0xfffffc1f == 0xd503241f:
		return true
	case op&0xffffffe0 == 0xd53bd040:
		b.load(0, tlsOffset/8, true)
	case op&0xffffffc0 == 0xd53b4400:
		b.load(0, tlsOffset/8+1+(op>>5&1), true)
	case op&0x1f000000 == 0x10000000:
		b.imm(0, b.adr(op))
		preservesFlags = true
	case op&0x1f800000 == 0x12800000:
		shift := op >> 21 & 3 * 16
		if shift >= width || op>>29&3 == 1 {
			return false
		}
		v := uint64(op>>5&65535) << shift
		if !sub {
			v = ^v
		}
		if !x {
			v &= 0xffffffff
		}
		b.imm(0, v)
		preservesFlags = !set
		if set {
			b.load(1, rd, false)
			b.imm(2, ^(uint64(65535) << shift))
			b.sized(x, 0x21, 0xd1)
			b.sized(x, 0x09, 0xc8)
		}
	case op&0x7fa00000 == 0x13800000:
		if op>>22&1 != op>>31 || amount >= width {
			return false
		}
		b.load(0, rm, false)
		b.load(1, rn, false)
		b.sized(x, 0x0f, 0xac, 0xc8, byte(amount)) // SHRD
		if !x && amount == 0 {
			b.ins(0x89, 0xc0)
		}
	case op&0x1fe00000 == 0x0b200000:
		if amount&7 > 4 {
			return false
		}
		b.load(0, rn, true)
		b.load(1, rm, false)
		switch amount >> 3 {
		case 0, 1:
			b.ins(0x0f, 0xb6+byte(amount>>3), 0xc9)
		case 2:
			b.ins(0x89, 0xc9)
		case 4, 5:
			b.ins(0x48, 0x0f, 0xbe+byte(amount>>3&1), 0xc9)
		case 6:
			b.ins(0x48, 0x63, 0xc9)
		}
		b.shift(x, 1, 0, amount&7)
		b.sized(x, 0x01+byte(op>>30&1)*0x28, 0xc8)
		if set {
			b.flags(sub, x)
		}
		sp = !set
	case op&0x1f800000 == 0x11000000 || op&0x1f200000 == 0x0b000000:
		immediate := op>>24&31 == 17
		if !immediate && (kind == 3 || amount >= width) {
			return false
		}
		b.load(0, rn, immediate)
		if immediate {
			v := (op >> 10 & 4095) << ((op >> 22 & 1) * 12)
			if !set {
				if sub {
					v = -v
				}
				if int32(v) == int32(int8(v)) {
					b.sized(x, 0x8d, 0x40, byte(v))
				} else {
					b.sized(x, 0x8d, 0x80)
					b.word(v)
				}
				preservesFlags = true
			} else if v < 128 {
				b.sized(x, 0x83, 0xc0+byte(op>>30&1)*0x28, byte(v))
			} else {
				b.sized(x, 0x05+byte(op>>30&1)*0x28)
				b.word(v)
			}
			sp = !set
		} else if !set && !sub && amount <= 3 && kind == 0 && rm != 31 {
			if rm == rn {
				b.sized(x, 0x8d, 0x04, byte(amount<<6))
			} else {
				b.load(1, rm, false)
				b.sized(x, 0x8d, 0x04, byte(8|amount<<6))
			}
		} else if amount == 0 && rm != 31 {
			b.regOp(x, 0x03+byte(op>>30&1)*0x28, 0, rm)
		} else {
			b.load(1, rm, false)
			b.shift(x, 1, kind, amount)
			b.sized(x, 0x01+byte(op>>30&1)*0x28, 0xc8)
		}
		if set {
			b.flags(sub, x)
		}
	case op&0x7fe0ffe0 == 0x2a0003e0:
		if rm == 31 {
			b.ins(0x31, 0xc0)
		} else {
			b.regOp(x, 0x8b, 0, rm)
			preservesFlags = true
		}
	case op&0x1f000000 == 0x0a000000 || op&0x1f800000 == 0x12000000:
		if op>>24&31 == 18 {
			l := bits.Len32(op>>22&1<<6|^amount&63) - 1
			elem := uint32(1) << max(0, l)
			s := amount & (elem - 1)
			if l < 1 || elem > width || s == elem-1 {
				return false
			}
			mask := uint64(1)<<(s+1) - 1
			rot := op >> 16 & (elem - 1)
			v := (mask>>rot | mask<<(elem-rot)) & (uint64(1)<<elem - 1)
			for i := elem; i < width; i *= 2 {
				v |= v << i
			}
			sp = !(set && sub)
			if !set && !sub && v == 0xffffffff && rn != 31 {
				b.regOp(false, 0x8b, 0, rn)
				break
			}
			if !x || v == uint64(int64(int32(v))) {
				b.load(0, rn, false)
				b.sized(x, [4]byte{0x25, 0x0d, 0x35, 0x25}[op>>29&3])
				b.word(uint32(v))
				if set && sub {
					b.flags(false, x)
				}
				break
			}
			b.imm(1, v)
		} else {
			if amount >= width {
				return false
			}
			b.load(1, rm, false)
			b.shift(x, 1, kind, amount)
			if op>>21&1 != 0 {
				b.sized(x, 0xf7, 0xd1)
			}
		}
		b.load(0, rn, false)
		b.sized(x, [4]byte{0x21, 0x09, 0x31, 0x21}[op>>29&3], 0xc8)
		if sub && set {
			b.flags(false, x)
		}
	case op&0x1f800000 == 0x13000000:
		r := op >> 16 & 63
		if op>>22&1 != op>>31 || r >= width || amount >= width || op>>29&3 == 3 {
			return false
		}
		b.load(0, rn, false)
		if !set && amount == width-1 {
			if sub {
				b.shift(x, 0, 1, r)
			} else {
				b.shift(x, 0, 2, r)
			}
			if !x && r == 0 {
				b.ins(0x89, 0xc0)
			}
			break
		}
		size, offset := amount+1, uint32(0)
		if r <= amount {
			size -= r
			b.shift(x, 0, 1, r)
		} else {
			offset = width - r
		}
		if sub && !set && size < 32 {
			b.ins(0x25)
			b.word(1<<size - 1)
			b.shift(x, 0, 0, offset)
			break
		}
		b.shift(x, 0, 0, width-size)
		if !sub && !set {
			b.shift(x, 0, 2, width-size-offset)
		} else {
			b.shift(x, 0, 1, width-size-offset)
		}
		if !x {
			b.ins(0x89, 0xc0)
		}
		if set {
			b.load(1, rd, false)
			b.imm(2, ^((uint64(1)<<size - 1) << offset))
			b.sized(x, 0x21, 0xd1)
			b.sized(x, 0x09, 0xc8)
		}
	case op&0x7fe0f800 == 0x1ac00800:
		b.load(0, rn, false)
		b.load(1, rm, false)
		b.divide(x, amount&1 != 0)
	case op&0x7fe0f000 == 0x1ac02000:
		b.load(0, rn, false)
		b.load(1, rm, false)
		b.sized(x, 0xd3, [4]byte{0xe0, 0xe8, 0xf8, 0xc8}[amount&3])
	case op&0x7ffff000 == 0x5ac00000:
		if amount == 3 && !x {
			return false
		}
		b.load(0, rn, false)
		if amount == 1 { // REV16
			b.swapBits(x, 8, 0x00ff00ff00ff00ff)
		} else {
			b.sized(x, 0x0f, 0xc8) // BSWAP
			switch amount {
			case 0: // RBIT
				b.swapBits(x, 1, 0x5555555555555555)
				b.swapBits(x, 2, 0x3333333333333333)
				b.swapBits(x, 4, 0x0f0f0f0f0f0f0f0f)
			case 2: // REV32
				if x {
					b.shift(true, 0, 3, 32)
				}
			}
		}
	case op&0x7ffff800 == 0x5ac01000:
		b.load(0, rn, false)
		if amount&1 != 0 { // CLS
			b.sized(x, 0x89, 0xc1)
			b.shift(x, 1, 2, width-1)
			b.sized(x, 0x31, 0xc8)
		}
		b.sized(x, 0x0f, 0xbd, 0xc0) // BSR
		b.ins(0x75, 5)
		b.imm(0, uint64(width*2-1))
		b.ins(0x83, 0xf0, byte(width-1))
		if amount&1 != 0 {
			b.ins(0xff, 0xc8)
		}
	case op&0xff60fc00 == 0x9b407c00:
		b.load(0, rn, false)
		b.load(1, rm, false)
		b.ins(0x48, 0xf7, 0xe9-byte(op>>23&1)*8, 0x48, 0x89, 0xd0)
	case op&0x7fe00000 == 0x1b000000 || op&0xff600000 == 0x9b200000:
		if op>>21&1 == 0 {
			b.load(0, rn, false)
			b.load(1, rm, false)
		} else if rn == 31 || rm == 31 {
			b.ins(0x31, 0xc0)
			b.ins(0x31, 0xc9)
		} else if op>>23&1 == 0 {
			b.regOp(true, 0x63, 0, rn)
			b.regOp(true, 0x63, 1, rm)
		} else {
			b.regOp(false, 0x8b, 0, rn)
			b.regOp(false, 0x8b, 1, rm)
		}
		b.sized(x, 0x0f, 0xaf, 0xc1)
		if op>>15&1 != 0 {
			b.sized(x, 0xf7, 0xd8)
		}
		if ra := op >> 10 & 31; ra != 31 {
			b.regOp(x, 0x03, 0, ra)
		}
	case op&0x1fe0fc00 == 0x1a000000:
		b.flagEnd = 0
		b.load(0, rn, false)
		b.load(1, rm, false)
		b.ins(0x0f, 0xba, 0xe3, 0)
		if sub {
			b.ins(0xf5) // CMC
		}
		b.sized(x, 0x11+byte(op>>30&1)*8, 0xc8)
		if set {
			b.flags(sub, x)
		}
	case op&0x3fe00410 == 0x3a400000:
		test := b.condition(op >> 12)
		b.discardFlags()
		at := b.jump8(0x70 | test)
		native := b.syntheticFlags(op&15, sub)
		other := b.jump8(0xeb)
		b.bind8(at)
		if sub && op>>11&1 != 0 && rn != 31 {
			b.load(0, rn, false)
			b.sized(x, 0x83, 0xe8)
			b.ins(byte(rm))
		} else {
			b.load(0, rn, false)
			if op>>11&1 != 0 {
				b.imm(1, uint64(rm))
			} else {
				b.load(1, rm, false)
			}
			b.sized(x, 0x01+byte(op>>30&1)*0x28, 0xc8)
		}
		if native {
			b.bind8(other)
			b.flags(sub, x)
		} else {
			b.flags(sub, x)
			b.flagEnd = 0
			b.bind8(other)
		}
		return true
	case op&0x3fe00800 == 0x1a800000:
		test := b.condition(op >> 12)
		if rn == 31 && rm == 31 && op>>10&1 != op>>30&1 {
			b.ins(0x0f, 0x90|test^1, 0xc0, 0x0f, 0xb6, 0xc0)
			preservesFlags = !sub
			if sub {
				b.sized(x, 0xf7, 0xd8)
			}
			break
		}
		if !sub && op>>10&1 == 0 && rn != 31 && rm != 31 {
			b.regOp(x, 0x8b, 0, rm)
			b.regOp(x, 0x8b, 1, rn)
			b.sized(x, 0x0f, 0x40|test, 0xc1)
			preservesFlags = true
			break
		}
		off := b.jump8(0x70 | test)
		b.load(0, rm, false)
		if sub {
			b.sized(x, 0xf7, 0xd0)
		}
		if op>>10&1 != 0 {
			b.sized(x, 0xff, 0xc0)
		}
		other := b.jump8(0xeb)
		b.bind8(off)
		b.load(0, rn, false)
		b.bind8(other)
		if !x {
			b.ins(0x89, 0xc0)
		}
	default:
		b.flagEnd = 0
		return b.float(op)
	}
	if preservesFlags && b.flagEnd != 0 && before == b.flagLive {
		// MOV, LEA and CMOV preserve EFLAGS but replace RAX. Branches may
		// still test EFLAGS directly, but cannot recapture NZCV from RAX.
		b.resultLive = false
		b.flagLive = len(b.code)
	}
	b.store(0, rd, sp)
	return true
}

func (a access) displacement() int64 {
	if a.post {
		return 0
	}
	return int64(a.offset)
}

func (b *compiler) lookAhead(a access) memoryWindow {
	// The range is relative to the base register after writeback.
	off := a.displacement()
	if a.update {
		off = 0
	}
	w := memoryWindow{rn: a.rn, lo: off, hi: off + int64(a.bytes()), write: a.kind == 0}
	for j := 1; j <= 12 && b.n+j < maxInstructions; j++ {
		pos := int(b.pc%pageSize) + 4*j
		if pos >= pageSize {
			break
		}
		op := binary.LittleEndian.Uint32(b.page.data[pos:])
		if op == 0 || op>>26&7 == 5 || op&0x7e000000 == 0x34000000 || op&0x7e000000 == 0x36000000 || op&0xff000000 == 0x54000000 {
			break
		}
		next, ok := decodeAccess(op, b.pc+uint64(j)*4)
		if !ok {
			continue
		}
		if next.rn != a.rn || next.indexed || next.literal || (next.kind == 0) != w.write {
			break
		}
		nextOff := next.displacement()
		lo, hi := min(w.lo, nextOff), max(w.hi, nextOff+int64(next.bytes()))
		if hi-lo > 128 {
			break
		}
		w.lo, w.hi = lo, hi
		if next.update {
			break
		}
	}
	return w
}

func (b *compiler) memory(a access) {
	b.flagEnd = 0
	b.bias = 0
	var win memoryWindow
	span := a.bytes()
	if !a.zero && !a.literal && !a.indexed {
		off := a.displacement()
		if b.win.rn == a.rn && b.win.write == (a.kind == 0) && off >= b.win.lo && off+int64(span) <= b.win.hi {
			b.bias = byte(off - b.win.lo)
			if a.update {
				b.load(0, a.rn, true)
				b.ins(0x48, 0x8d, 0x88)
				b.word(uint32(a.offset))
			}
			b.transfer(a)
			return
		}
		overwritesBase := a.kind != 0 && !a.vector && a.rn != 31 && (a.rt == a.rn || a.pair && a.rt2 == a.rn)
		if !overwritesBase && !a.post && b.page != nil {
			win = b.lookAhead(a)
			if a.update {
				off = 0
			}
			span = uint32(win.hi - win.lo)
			b.bias = byte(off - win.lo)
		}
	}
	b.win = memoryWindow{}

	if a.zero {
		b.load(0, a.rn, false)
		b.ins(0x48, 0x83, 0xe0, 0xc0)
	} else if a.literal {
		b.imm(0, a.offset)
	} else {
		b.load(0, a.rn, true)
		if a.indexed {
			b.load(1, a.rm, false)
			switch a.extend {
			case 2:
				b.ins(0x89, 0xc9)
			case 6:
				b.ins(0x48, 0x63, 0xc9)
			}
			b.shift(true, 1, 0, a.scale)
			b.ins(0x48, 0x01, 0xc8)
		} else if a.update {
			b.ins(0x48, 0x8d, 0x88) // LEA RCX,[RAX+delta]
			b.word(uint32(a.offset))
			if !a.post {
				b.ins(0x48, 0x89, 0xc8)
			}
		} else if a.offset != 0 {
			b.ins(0x48, 0x05)
			b.word(uint32(a.offset))
		}
	}
	// A span crossing a page returns to the interpreter at the original
	// instruction, before the transfer or any writeback.
	if b.bias != 0 {
		b.ins(0x48, 0x83, 0xe8, b.bias)
	}
	if b.hot || b.indexedHints && a.indexed {
		b.hintedAddress(a, span)
	} else {
		b.translate(a, span, 0)
	}
	if a.zero {
		b.ins(0x66, 0x0f, 0xef, 0xc0)
		for i := byte(0); i < 64; i += 16 {
			b.ins(0xf3, 0x41, 0x0f, 0x7f, 0x41, i)
		}
		return
	}
	b.transfer(a)
	b.win = win
}

func (b *compiler) hintedAddress(a access, span uint32) {
	// Multiplicative hashing spreads neighbouring instructions over the hint slots.
	index := (b.pc >> 2) * 0x9e3779b97f4a7c15 >> (64 - hintBits)
	if a.kind == 0 {
		index += hintSlots
	}
	slot := uint32(unsafe.Offsetof(tlb{}.archTLB)) + uint32(index)*16
	b.ins(0x4c, 0x8b, 0x8e)
	b.word(slot)
	// Adding a negated page base carries iff the address is at or above
	// that base. Zero never carries, so page zero uses the ordinary TLB.
	b.ins(0x49, 0x01, 0xc1)
	miss := b.jump8(0x73)
	b.ins(0x49, 0x81, 0xf9)
	b.word(pageSize - span)
	hit := b.jump8(0x76)
	b.bind8(miss)
	b.translate(a, span, slot)
	// Skip clearing the table in engines that never populated a hint.
	b.ins(0xc6, 0x86)
	b.word(uint32(unsafe.Offsetof(tlb{}.hintsUsed)))
	b.ins(1)
	b.bind8(hit)
	b.ins(0x4c, 0x03, 0x8e)
	b.word(slot + 8)
}

func (b *compiler) translate(a access, span, slot uint32) {
	// RDX = index * 32. R9 = biased address - access tag. A single
	// unsigned comparison handles a miss, denial or page crossing.
	b.ins(0x89, 0xc2, 0x81, 0xe2)
	b.word(255 * pageSize)
	b.ins(0x4c, 0x8d, 0x8c, 0x10)
	b.word(pageSize)
	b.ins(0xc1, 0xea, 7)
	ptrOff := byte(8)
	if a.kind == 0 {
		b.ins(0x4c, 0x2b, 0x4c, 0x16, 24)
		ptrOff = 16
	} else {
		b.ins(0x4c, 0x2b, 0x0c, 0x16)
	}
	b.ins(0x49, 0x81, 0xf9)
	b.word(pageSize - span)
	resume := b.jump8(0x76)
	b.imm(2, b.pc)
	b.imm(1, uint64(b.n)<<16|uint64(a.request()&256|span))
	b.ins(0xff, 0x64, 0x24, 8) // JMP [RSP+8] to the miss handler
	b.bind8(resume)
	if slot == 0 {
		b.ins(0x4c, 0x03, 0x4c, 0x16, ptrOff)
		return
	}
	// Record -(VA - offset) and the host page, leaving the offset in R9.
	b.ins(0x4c, 0x29, 0xc8, 0x48, 0xf7, 0xd8, 0x48, 0x89, 0x86)
	b.word(slot)
	b.ins(0x48, 0x8b, 0x44, 0x16, ptrOff, 0x48, 0x89, 0x86)
	b.word(slot + 8)
}

func (b *compiler) transfer(a access) {
	b.accessReg(a, a.rt, 0)
	if a.pair {
		b.accessReg(a, a.rt2, 1)
	}
	if a.update {
		b.store(1, a.rn, true)
	}
}

func (b *compiler) accessReg(a access, reg uint32, index byte) {
	offset := b.bias + (index << a.size)
	if a.vector && a.size == 4 {
		if a.kind == 0 {
			b.ins(0xf3, 0x0f, 0x6f, 0x87)
			b.word(vectorOffset + reg*16)
			b.ins(0xf3, 0x41, 0x0f, 0x7f, 0x41, offset)
		} else {
			b.ins(0xf3, 0x41, 0x0f, 0x6f, 0x41, offset)
			b.ins(0xf3, 0x0f, 0x7f, 0x87)
			b.word(vectorOffset + reg*16)
		}
		return
	}
	if a.vector {
		reg = vectorOffset/8 + reg*2
	}
	if a.kind == 0 {
		b.load(0, reg, false)
		switch a.size {
		case 0:
			b.ins(0x41, 0x88, 0x41, offset)
		case 1:
			b.ins(0x66, 0x41, 0x89, 0x41, offset)
		case 2:
			b.ins(0x41, 0x89, 0x41, offset)
		case 3:
			b.ins(0x49, 0x89, 0x41, offset)
		}
		return
	}
	switch a.size {
	case 0, 1:
		rex, ext := byte(0x41), byte(0xb6+a.size)
		if a.kind >= 2 {
			ext += 8
		}
		if a.kind == 2 {
			rex = 0x49
		}
		b.ins(rex, 0x0f, ext, 0x41, offset)
	case 2:
		if a.kind == 2 {
			b.ins(0x49, 0x63, 0x41, offset)
		} else {
			b.ins(0x41, 0x8b, 0x41, offset)
		}
	case 3:
		b.ins(0x49, 0x8b, 0x41, offset)
	}
	b.store(0, reg, false)
	if a.vector {
		b.ins(0x31, 0xc0)
		b.store(0, reg+1, false)
	}
}

// The false arm of CCMP/CCMN must reproduce both EFLAGS and the sign
// and zero of RAX for capture. A 64-bit -1 works for either guest width.
// SUB inverts carry. INC and DEC preserve CF.
func (b *compiler) syntheticFlags(v uint32, sub bool) bool {
	raw := v
	if sub {
		raw ^= 2
	}
	switch raw {
	case 0:
		b.ins(0x31, 0xc0, 0xff, 0xc0) // 0 + 1
	case 2:
		b.ins(0x31, 0xc0, 0x83, 0xe8, 0xff) // SUB EAX, -1
	case 4:
		b.ins(0x31, 0xc0)
	case 6:
		b.ins(0x31, 0xc0, 0xf9) // zero then STC
	case 8:
		b.ins(0x31, 0xc0, 0x48, 0xff, 0xc8) // 0 - 1
	case 10:
		b.ins(0x31, 0xc0, 0x48, 0x83, 0xe8, 1) // SUB RAX, 1
	default:
		b.setFlags(v)
		return false
	}
	return true
}
