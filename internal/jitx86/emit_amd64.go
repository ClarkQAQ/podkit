package jitx86

import (
	"encoding/binary"
	"unsafe"

	"github.com/ClarkQAQ/podkit/internal/x86"
	x "golang.org/x/arch/x86/x86asm"
)

const compileThreshold = 10
const hintSlots = 0

func (*Engine) prepareHints() {}

// Generated code uses DI for CPU, SI for TLB, AX for packed status flags.
// BX and CX are decoded operands, R8 is guest address, R11 is translated.
// DX and CX carry the resume PC and retired count back to the trampoline.
type emitter struct {
	targets                  map[uint16]block
	entry                    uintptr
	code                     []byte
	pc, next                 uint64
	count                    int
	end, flagsLive, discard  bool
	follow                   bool
	deferFlags, pendingFlags bool
	first                    uint64
	start                    int
}

func (b *emitter) emit(block []insn, concurrent bool) ([]byte, int) {
	*b = emitter{code: b.code[:0], targets: b.targets, entry: b.entry}
	if len(block) > 0 {
		b.first = block[0].pc
	}
	for j := 0; j < len(block); j++ {
		p := &block[j]
		mark := len(b.code)
		b.discard = overwritten(block[j+1:])
		b.pc, b.next = p.pc, p.pc+uint64(p.inst.Len)
		rel, direct := p.inst.Args[0].(x.Rel)
		b.follow = j+1 < len(block) && direct && block[j+1].pc == b.next+uint64(rel)
		// A branch can consume live host flags directly. If the fallthrough
		// overwrites them, only the taken exit needs a packed copy.
		b.deferFlags = false
		if j+2 < len(block) && overwritten(block[j+2:]) {
			branch := &block[j+1]
			rel, ok := branch.inst.Args[0].(x.Rel)
			b.deferFlags = ok && condition(branch.inst.Op) != 255 && branch.pc+uint64(branch.inst.Len)+uint64(rel) != b.first
		}
		if !concurrent {
			var n int
			switch p.inst.Op {
			case x.PUSH, x.POP:
				n = b.stackBatch(block[j:])
			case x.MOV:
				if p.inst.MemBytes != 0 {
					n = b.movBatch(block[j:])
				}
			}
			if n > 0 {
				b.count += n
				j += n - 1
				b.next = block[j].pc + uint64(block[j].inst.Len)
				if b.end {
					break
				}
				continue
			}
		}
		if !b.instruction(&p.inst) {
			b.code = b.code[:mark]
			b.next = p.pc
			break
		}
		b.count++
		if b.end {
			break
		}
	}
	if b.count != 0 {
		if !b.end {
			b.exit(b.next, b.count)
		} else {
			b.retire(b.count)
		}
	}
	return b.code, b.count
}
func (b *emitter) add(v ...byte) { b.code = append(b.code, v...) }
func (b *emitter) u32(v uint32)  { b.code = binary.LittleEndian.AppendUint32(b.code, v) }
func (b *emitter) imm(r byte, v uint64) {
	if v>>32 == 0 {
		b.add(0xb8 + r)
		b.u32(uint32(v))
		return
	}
	b.add(0x48, 0xb8+r)
	b.code = binary.LittleEndian.AppendUint64(b.code, v)
}
func (b *emitter) retire(n int) {
	b.add(0xb9)
	b.u32(uint32(n))
	if n != 0 {
		b.add(0x41, 0xff, 0xe7) // JMP R15 to the shared dispatcher
	} else {
		b.add(0xc3)
	}
}

func gpr(r x.Reg) (offset byte, width int) {
	switch {
	case r >= x.AL && r <= x.BL:
		return byte(r-x.AL) * 8, 1
	case r >= x.AH && r <= x.BH:
		return byte(r-x.AH)*8 + 1, 1
	case r >= x.SPB && r <= x.R15B:
		return byte(r-x.SPB+4) * 8, 1
	case r >= x.AX && r <= x.R15W:
		return byte(r-x.AX) * 8, 2
	case r >= x.EAX && r <= x.R15L:
		return byte(r-x.EAX) * 8, 4
	case r >= x.RAX && r <= x.R15:
		return byte(r-x.RAX) * 8, 8
	}
	return 0, 0
}

func widthOf(i *x.Inst, a x.Arg) int {
	if r, ok := a.(x.Reg); ok {
		_, n := gpr(r)
		return n
	}
	return i.MemBytes
}

func (b *emitter) prefix(n int, rex byte) {
	switch n {
	case 2:
		b.add(0x66)
	case 8:
		rex |= 8
	}
	if rex != 0 {
		b.add(0x40 | rex)
	}
}

// load decodes an operand into one of the low host registers. R11 must
// already point at the memory operand when present.
func (b *emitter) load(a x.Arg, n int, r byte, sign bool) bool {
	var rex byte
	var tail byte
	mod := r << 3
	switch a := a.(type) {
	case x.Imm:
		b.imm(r, uint64(a))
		return true
	case x.Rel:
		b.imm(r, b.next+uint64(a))
		return true
	case x.Reg:
		tail, n = gpr(a)
		if n == 0 {
			return false
		}
		mod |= 0x47
	case x.Mem:
		rex = 1
		mod |= 3
	default:
		return false
	}
	if sign || n == 8 {
		rex |= 8
	}
	if rex != 0 {
		b.add(0x40 | rex)
	}
	switch {
	case n == 1 || n == 2:
		op := byte(0xb6 + n - 1)
		if sign {
			op += 8
		}
		b.add(0x0f, op)
	case n == 4 && sign:
		b.add(0x63)
	case n == 4 || n == 8:
		b.add(0x8b)
	default:
		return false
	}
	b.add(mod)
	if mod&0x40 != 0 {
		b.add(tail)
	}
	return true
}

func (b *emitter) store(a x.Arg, n int, r byte) bool {
	mod := r << 3
	op := byte(0x89)
	if n == 1 {
		op = 0x88
	}
	switch a := a.(type) {
	case x.Reg:
		off, w := gpr(a)
		if w == 0 || n != w {
			return false
		}
		if w == 4 {
			w = 8
		} // 32-bit operations have cleared the high half
		b.prefix(w, 0)
		b.add(op, mod|0x47, off)
	case x.Mem:
		b.prefix(n, 1)
		b.add(op, mod|3)
	default:
		return false
	}
	return true
}

func (b *emitter) address(a x.Mem, addrSize int, lea bool) bool {
	var disp int64
	if a.Base == x.RIP || a.Base == x.EIP || a.Base == 0 {
		v := uint64(a.Disp)
		if a.Base != 0 {
			v += b.next
		}
		b.add(0x49, 0xb8)
		b.code = binary.LittleEndian.AppendUint64(b.code, v)
	} else {
		off, n := gpr(a.Base)
		if n < 4 {
			return false
		}
		b.add(0x4c, 0x8b, 0x47, off)
		disp = a.Disp
		if int64(int32(disp)) != disp {
			return false
		}
	}
	if a.Index != 0 {
		off, n := gpr(a.Index)
		if n < 4 {
			return false
		}
		if a.Index != a.Base {
			b.add(0x4c, 0x8b, 0x4f, off)
		}
		scale := byte(0)
		switch a.Scale {
		case 2:
			scale = 64
		case 4:
			scale = 128
		case 8:
			scale = 192
		}
		if a.Index != a.Base {
			scale |= 8
		}
		if disp == 0 {
			b.add(0x4f, 0x8d, 0x04, scale)
		} else if disp >= -128 && disp <= 127 {
			b.add(0x4f, 0x8d, 0x44, scale, byte(disp))
		} else {
			b.add(0x4f, 0x8d, 0x84, scale)
			b.u32(uint32(disp))
		}
	} else if disp != 0 {
		if disp >= -128 && disp <= 127 {
			b.add(0x4d, 0x8d, 0x40, byte(disp))
		} else {
			b.add(0x4d, 0x8d, 0x80)
			b.u32(uint32(disp))
		}
	}
	if addrSize == 32 {
		b.add(0x45, 0x89, 0xc0)
	}
	if !lea && (a.Segment == x.FS || a.Segment == x.GS) {
		b.add(0x4c, 0x03, 0x87)
		b.u32(uint32(unsafe.Offsetof(x86.CPU{}.FS)) + uint32(a.Segment-x.FS)*8)
	}
	return true
}

func (b *emitter) memory(a x.Mem, addrSize, n int, write bool) bool {
	if n != 1 && n != 2 && n != 4 && n != 8 && n != 10 && n != 16 {
		return false
	}
	return b.span(a, addrSize, n, write)
}

// Subtract the biased tag before adding the host page. One unsigned
// comparison rejects misses, permission mismatches and page crossings.
func (b *emitter) span(a x.Mem, addrSize, n int, write bool) bool {
	if !b.address(a, addrSize, false) {
		return false
	}
	b.flagsLive = false
	off := byte(0)
	if write {
		off = 16
	}
	b.add(0x45, 0x89, 0xc2, 0x41, 0x81, 0xe2)
	b.u32(255 * 4096) // r10=slot*4096
	b.add(0x4f, 0x8d, 0x9c, 0x10)
	b.u32(4096)                // r11=r8+r10+4096
	b.add(0x41, 0xc1, 0xea, 7) // r10=slot*32
	if off == 0 {
		b.add(0x4e, 0x2b, 0x1c, 0x16)
	} else {
		b.add(0x4e, 0x2b, 0x5c, 0x16, 16)
	}
	b.add(0x49, 0x81, 0xfb)
	b.u32(uint32(4096 - n))
	b.add(0x76, 0)
	hit := len(b.code) - 1
	b.miss(n, uint32(off/16))
	b.code[hit] = byte(len(b.code) - hit - 1)
	b.add(0x4e, 0x03, 0x5c, 0x16, off+8) // add r11,[rsi+r10+off+8]
	return true
}

func (b *emitter) restoreFlags() {
	if b.flagsLive {
		return
	}
	b.flagsLive = true
	b.add(0x89, 0xc2, 0x04, 0x7f, 0x9e, 0x89, 0xd0) // add al,127 restores OF; SAHF restores the other bits
}

func (b *emitter) saveFlags() {
	b.flagsLive = true
	if b.deferFlags {
		b.pendingFlags = true
	} else if !b.discard {
		b.packFlags()
	}
}

func (b *emitter) packFlags() {
	b.add(0x0f, 0x90, 0xc0, 0x9f) // seto al; lahf
	b.pendingFlags = false
}

func condition(op x.Op) byte {
	switch op {
	case x.JO, x.SETO, x.CMOVO:
		return 0
	case x.JNO, x.SETNO, x.CMOVNO:
		return 1
	case x.JB, x.SETB, x.CMOVB:
		return 2
	case x.JAE, x.SETAE, x.CMOVAE:
		return 3
	case x.JE, x.SETE, x.CMOVE:
		return 4
	case x.JNE, x.SETNE, x.CMOVNE:
		return 5
	case x.JBE, x.SETBE, x.CMOVBE:
		return 6
	case x.JA, x.SETA, x.CMOVA:
		return 7
	case x.JS, x.SETS, x.CMOVS:
		return 8
	case x.JNS, x.SETNS, x.CMOVNS:
		return 9
	case x.JP, x.SETP, x.CMOVP:
		return 10
	case x.JNP, x.SETNP, x.CMOVNP:
		return 11
	case x.JL, x.SETL, x.CMOVL:
		return 12
	case x.JGE, x.SETGE, x.CMOVGE:
		return 13
	case x.JLE, x.SETLE, x.CMOVLE:
		return 14
	case x.JG, x.SETG, x.CMOVG:
		return 15
	}
	return 255
}

func (b *emitter) instruction(i *x.Inst) bool {
	a, c := i.Args[0], i.Args[1]
	switch i.Op {
	case x.NOP, x.PAUSE, x.PREFETCHNTA, x.PREFETCHT0, x.PREFETCHT1, x.PREFETCHT2, x.PREFETCHW:
		return true
	}
	if i.Op == x.LEA {
		m, ok := c.(x.Mem)
		if !ok || !b.address(m, i.AddrSize, true) {
			return false
		}
		n := widthOf(i, a)
		b.prefix(n, 4)
		b.add(0x89, 0xc3)
		return b.store(a, n, 3)
	}
	switch i.Op {
	case x.STOSB, x.STOSW, x.STOSD, x.STOSQ, x.MOVSB, x.MOVSW, x.MOVSD, x.MOVSQ:
		return b.stringOp(i)
	case x.FLD, x.FILD, x.FLD1, x.FLDZ, x.FST, x.FSTP, x.FMULP,
		x.FADD, x.FSUBP, x.FCOMI, x.FCOMIP, x.FUCOMI, x.FUCOMIP, x.FXCH,
		x.FISTP, x.FISTTP, x.FLDCW, x.FNSTCW:
		return b.extended(i)
	case x.PUSH, x.POP, x.RET, x.CALL, x.LEAVE:
		return b.stack(i)
	}
	if xmm(a) || xmm(c) {
		return b.vector(i)
	}
	n := widthOf(i, a)
	if m, ok := a.(x.Mem); ok {
		write := i.Op != x.CMP && i.Op != x.TEST && i.Op != x.JMP && i.Op != x.IMUL && i.Op != x.MUL && i.Op != x.DIV && i.Op != x.BT
		if !b.memory(m, i.AddrSize, i.MemBytes, write) {
			return false
		}
		if write && i.Op != x.MOV && !(i.Op >= x.SETA && i.Op <= x.SETS) {
			// A writable entry alone does not authorize an RMW load. Refill the
			// read translation after COW, or fault through the interpreter.
			b.add(0x4e, 0x8b, 0x0c, 0x16, 0x4e, 0x3b, 0x4c, 0x16, 16, 0x75, 12)
			b.add(0x4e, 0x8b, 0x4c, 0x16, 8, 0x4e, 0x3b, 0x4c, 0x16, 24, 0x74, 0)
			hit := len(b.code) - 1
			b.miss(i.MemBytes, 0)
			b.code[hit] = byte(len(b.code) - hit - 1)
		}
	} else if m, ok := c.(x.Mem); ok {
		if !b.memory(m, i.AddrSize, i.MemBytes, false) {
			return false
		}
	}
	if cc := condition(i.Op); cc != 255 {
		b.restoreFlags()
		switch {
		case i.Op >= x.JA && i.Op <= x.JS:
			rel, ok := a.(x.Rel)
			if !ok {
				return false
			}
			target := b.next + uint64(rel)
			if b.follow {
				target, b.next = b.next, target
				cc ^= 1
			}
			if target == b.first && !b.follow {
				b.backedge(cc)
				return true
			}
			b.add(0x70|(cc^1), 0)
			fallthroughAt := len(b.code) - 1
			if b.pendingFlags {
				b.packFlags()
			}
			b.exit(target, b.count+1)
			b.code[fallthroughAt] = byte(len(b.code) - fallthroughAt - 1)
			return true
		case i.Op >= x.SETA && i.Op <= x.SETS:
			b.add(0x0f, 0x90+cc, 0xc3)
		default:
			if !b.load(a, n, 3, false) || !b.load(c, n, 1, false) {
				return false
			}
			b.prefix(n, 0)
			b.add(0x0f, 0x40+cc, 0xd9)
		}
		return b.store(a, n, 3)
	}
	switch i.Op {
	case x.CMPXCHG:
		if _, mem := a.(x.Mem); !mem || !b.load(c, n, 1, false) || !b.load(a, n, 3, false) {
			return false
		}
		// Compare the guest accumulator with the loaded value explicitly.
		// Only a failed comparison updates the accumulator.
		b.prefix(n, 0)
		if n == 1 {
			b.add(0x38, 0x1f)
		} else {
			b.add(0x39, 0x1f)
		}
		b.add(0x75, 0)
		fail := len(b.code) - 1
		b.store(a, n, 1)
		b.add(0xeb, 0)
		done := len(b.code) - 1
		b.code[fail] = byte(done - fail)
		if n == 4 {
			n = 8
		}
		b.prefix(n, 0)
		if n == 1 {
			b.add(0x88, 0x1f)
		} else {
			b.add(0x89, 0x1f)
		}
		b.code[done] = byte(len(b.code) - done - 1)
		b.saveFlags()
		return true
	case x.XCHG:
		if _, ok := a.(x.Reg); !ok {
			return false
		}
		if _, ok := c.(x.Reg); !ok {
			return false
		}
		return b.load(a, n, 3, false) && b.load(c, n, 1, false) && b.store(a, n, 1) && b.store(c, n, 3)
	case x.BT:
		if _, mem := a.(x.Mem); mem {
			if _, immediate := c.(x.Imm); !immediate {
				return false
			}
		}
		if !b.load(a, n, 3, false) || !b.load(c, n, 1, false) {
			return false
		}
		b.prefix(n, 0)
		b.add(0x0f, 0xa3, 0xcb)                               // bt bx,cx
		b.add(0x0f, 0x92, 0xc2, 0x80, 0xe4, 0xfe, 0x08, 0xd4) // replace only CF in AH
		b.flagsLive = false
		return true
	case x.DIV:
		if n != 4 && n != 8 || !b.load(a, n, 1, false) {
			return false
		}
		b.prefix(n, 0)
		b.add(0x8b, 0x57, 16) // high half of dividend
		b.prefix(n, 0)
		b.add(0x39, 0xca)
		b.require(2) // high < divisor rules out both division traps
		b.add(0x89, 0xc3, 0x48, 0x8b, 0x07)
		b.prefix(n, 0)
		b.add(0xf7, 0xf1)
		b.add(0x48, 0x89, 0x07, 0x48, 0x89, 0x57, 16, 0x89, 0xd8)
		return true
	case x.CDQE, x.CWDE, x.CBW:
		n = i.DataSize / 8
		src := x.EAX
		if n == 4 {
			src = x.AX
		} else if n == 2 {
			src = x.AL
		}
		if !b.load(src, n/2, 3, true) {
			return false
		}
		if n == 4 {
			b.add(0x89, 0xdb)
		}
		return b.store(x.Reg(int(x.AX)+16*(n/4)), n, 3)
	case x.CDQ, x.CQO, x.CWD:
		n = i.DataSize / 8
		b.prefix(n, 0)
		b.add(0x8b, 0x1f)
		b.prefix(n, 0)
		b.add(0xc1, 0xfb, byte(n*8-1))
		b.flagsLive = false
		return b.store(x.Reg(int(x.DX)+16*(n/4)), n, 3)
	case x.IMUL, x.MUL:
		if c == nil {
			if n != 4 && n != 8 || !b.load(a, n, 1, false) {
				return false
			}
			b.add(0x89, 0xc3, 0x48, 0x8b, 0x07) // save guest flags and load accumulator
			b.prefix(n, 0)
			if i.Op == x.IMUL {
				b.add(0xf7, 0xe9)
			} else {
				b.add(0xf7, 0xe1)
			}
			b.add(0x48, 0x89, 0x07, 0x48, 0x89, 0x57, 0x10, 0x89, 0xd8)
		} else {
			left, right := a, c
			if i.Args[2] != nil {
				left, right = c, i.Args[2]
			}
			if !b.load(left, n, 3, false) || !b.load(right, n, 1, false) {
				return false
			}
			b.prefix(n, 0)
			b.add(0x0f, 0xaf, 0xd9)
			if !b.store(a, n, 3) {
				return false
			}
		}
		// Only CF and OF are defined. Preserve all other flags like the interpreter.
		b.add(0x0f, 0x90, 0xc0, 0x80, 0xe4, 0xfe, 0x08, 0xc4)
		b.flagsLive = false
		return true
	case x.BSWAP:
		if n != 4 && n != 8 || !b.load(a, n, 3, false) {
			return false
		}
		b.prefix(n, 0)
		b.add(0x0f, 0xcb)
		return b.store(a, n, 3)
	case x.BSF, x.BSR:
		if !b.load(a, n, 3, false) || !b.load(c, n, 1, false) {
			return false
		}
		b.prefix(n, 0)
		op := byte(0xbc)
		if i.Op == x.BSR {
			op++
		}
		b.add(0x0f, op, 0xd9)
		b.add(0x0f, 0x94, 0xc2, 0xc0, 0xe2, 6, 0x80, 0xe4, 0xbf, 0x08, 0xd4)
		b.flagsLive = false
		if n == 4 {
			b.add(0x84, 0xd2, 0x75, 4)
		} // preserve upper bits on a zero input
		return b.store(a, n, 3)
	case x.JMP:
		if b.follow {
			return true
		}
		if rel, ok := a.(x.Rel); ok {
			b.jump(b.next+uint64(rel), b.count+1)
		}
		if !b.load(a, 8, 2, false) {
			return false
		}
		b.end = true
		return true
	case x.MOV, x.MOVZX, x.MOVSXD, x.MOVSX:
		if !b.load(c, i.MemBytes, 3, i.Op == x.MOVSX || i.Op == x.MOVSXD) {
			return false
		}
		if v, imm := c.(x.Imm); n == 4 && (i.Op == x.MOVSX || i.Op == x.MOVSXD || imm && v < 0) {
			b.add(0x89, 0xdb)
		}
		return b.store(a, n, 3)
	case x.ADD, x.OR, x.ADC, x.SBB, x.AND, x.SUB, x.XOR, x.CMP, x.TEST:
		var op byte
		switch i.Op {
		case x.OR:
			op = 0x08
		case x.ADC:
			op = 0x10
			b.add(0x9e)
		case x.SBB:
			op = 0x18
			b.add(0x9e)
		case x.AND:
			op = 0x20
		case x.SUB:
			op = 0x28
		case x.XOR:
			op = 0x30
		case x.CMP:
			op = 0x38
		case x.TEST:
			op = 0x84
		}
		if v, imm := c.(x.Imm); imm {
			if !b.immediateALU(a, n, op, v) {
				return false
			}
		} else if a == c && (i.Op == x.XOR || i.Op == x.SUB || i.Op == x.CMP) {
			b.add(0x31, 0xdb)
		} else if reg, ok := c.(x.Reg); ok && a != c {
			if !b.load(a, n, 3, false) {
				return false
			}
			off, w := gpr(reg)
			if w != n {
				return false
			}
			if i.Op != x.TEST {
				op += 2
			}
			if n != 1 {
				op++
			}
			b.prefix(n, 0)
			b.add(op, 0x5f, off)
		} else {
			if !b.load(a, n, 3, false) {
				return false
			}
			mod := byte(0xcb)
			if a == c {
				mod = 0xdb
			} else if !b.load(c, n, 1, false) {
				return false
			}
			if n != 1 {
				op++
			}
			b.prefix(n, 0)
			b.add(op, mod)
		}
		b.saveFlags()
		return i.Op == x.CMP || i.Op == x.TEST || b.store(a, n, 3)
	case x.INC, x.DEC, x.NEG, x.NOT:
		if !b.load(a, n, 3, false) {
			return false
		}
		op, mod := byte(0xfe), byte(0xc3)
		switch i.Op {
		case x.INC:
			if !b.flagsLive {
				b.add(0x9e)
			}
		case x.DEC:
			if !b.flagsLive {
				b.add(0x9e)
			}
			mod = 0xcb
		case x.NEG:
			op, mod = 0xf6, 0xdb
		case x.NOT:
			op, mod = 0xf6, 0xd3
		}
		if n != 1 {
			op++
		}
		b.prefix(n, 0)
		b.add(op, mod)
		if i.Op != x.NOT {
			b.saveFlags()
		}
		return b.store(a, n, 3)
	case x.SHL, x.SHR, x.SAR, x.ROL, x.ROR, x.RCL, x.RCR:
		if !b.load(a, n, 3, false) || !b.load(c, n, 1, false) {
			return false
		}
		b.restoreFlags()
		mod := byte(0xc3)
		switch i.Op {
		case x.ROR:
			mod = 0xcb
		case x.RCL:
			mod = 0xd3
		case x.RCR:
			mod = 0xdb
		case x.SHL:
			mod = 0xe3
		case x.SHR:
			mod = 0xeb
		case x.SAR:
			mod = 0xfb
		}
		b.prefix(n, 0)
		if n == 1 {
			b.add(0xd2, mod)
		} else {
			b.add(0xd3, mod)
		}
		b.saveFlags()
		return b.store(a, n, 3)
	}
	return false
}

func (b *emitter) stack(i *x.Inst) bool {
	if i.DataSize == 16 {
		return false
	}
	a := i.Args[0]
	m, indirect := a.(x.Mem)
	if indirect {
		if i.Op != x.CALL && i.Op != x.PUSH || i.MemBytes != 8 {
			return false
		}
		if !b.memory(m, i.AddrSize, 8, false) || !b.load(a, 8, 1, false) {
			return false
		}
	}
	push := i.Op == x.PUSH || i.Op == x.CALL
	addr := x.Mem{Base: x.RSP}
	if i.Op == x.LEAVE {
		addr.Base = x.RBP
	}
	if push {
		addr.Disp = -8
	}
	if !b.memory(addr, 64, 8, push) {
		return false
	}
	switch i.Op {
	case x.CALL:
		if b.follow {
			b.imm(3, b.next)
			break
		}
		if indirect {
			b.add(0x48, 0x89, 0xca)
		} else if !b.load(a, 8, 2, false) {
			return false
		}
		b.imm(3, b.next)
		b.end = true
	case x.PUSH:
		if indirect {
			b.add(0x48, 0x89, 0xcb)
		} else if !b.load(a, 8, 3, false) {
			return false
		}
	case x.RET:
		if a != nil {
			return false
		}
		b.add(0x49, 0x8b, 0x13)
		b.end = true
	case x.POP, x.LEAVE:
		if i.Op == x.LEAVE {
			a = x.RBP
		}
		b.add(0x49, 0x8b, 0x1b)
	}
	if push {
		b.add(0x49, 0x89, 0x1b)
	} else {
		b.add(0x49, 0x83, 0xc0, 8)
	}
	b.add(0x4c, 0x89, 0x47, 32)
	if rel, ok := a.(x.Rel); i.Op == x.CALL && ok && !b.follow {
		b.jump(b.next+uint64(rel), b.count+1)
	}
	return i.Op != x.POP && i.Op != x.LEAVE || b.store(a, 8, 3)
}

// The entry frame holds the miss exit. CX packs count, size and write bit.
func (b *emitter) miss(n int, write uint32) {
	b.imm(2, b.pc)
	b.imm(1, uint64(b.count)|uint64(n)<<8|uint64(write)<<16)
	b.add(0xff, 0x64, 0x24, 8)
}

func xmm(a x.Arg) bool {
	r, ok := a.(x.Reg)
	return ok && r >= x.X0 && r <= x.X15
}

func (b *emitter) xmmMem(r x.Reg, op byte, host byte) {
	b.add(0xf3, 0x0f, op, 0x87|host<<3)
	b.u32(uint32(unsafe.Offsetof(x86.CPU{}.XMM)) + uint32(r-x.X0)*16)
}

// SIMD here is confined to bit operations, moves and integer lanes. Host
// MXCSR and its rounding mode must not leak into guest floating point.
func (b *emitter) vector(i *x.Inst) bool {
	a, c := i.Args[0], i.Args[1]
	d, _ := a.(x.Reg)
	src, _ := c.(x.Reg)
	if m, ok := a.(x.Mem); ok {
		if !b.memory(m, i.AddrSize, i.MemBytes, true) {
			return false
		}
	} else if m, ok := c.(x.Mem); ok {
		if !b.memory(m, i.AddrSize, i.MemBytes, false) {
			return false
		}
	}
	switch i.Op {
	case x.MOVHPS, x.MOVHPD, x.MOVLPS, x.MOVLPD:
		if i.MemBytes != 8 {
			return false
		}
		off := uint32(unsafe.Offsetof(x86.CPU{}.XMM))
		if i.Op == x.MOVHPS || i.Op == x.MOVHPD {
			off += 8
		}
		if xmm(a) {
			b.add(0x49, 0x8b, 0x1b, 0x48, 0x89, 0x9f)
			b.u32(off + uint32(d-x.X0)*16)
		} else {
			b.add(0x48, 0x8b, 0x9f)
			b.u32(off + uint32(src-x.X0)*16)
			b.add(0x49, 0x89, 0x1b)
		}
		return true
	case x.COMISD, x.UCOMISD, x.COMISS, x.UCOMISS:
		return b.compareFloat(i)
	case x.MOVD, x.MOVQ, x.MOVSD_XMM, x.MOVSS:
		n := 8
		if i.Op == x.MOVD || i.Op == x.MOVSS {
			n = 4
		}
		if xmm(c) {
			b.xmmMem(src, 0x6f, 0)
			b.add(0x66)
			b.prefix(n, 0)
			b.add(0x0f, 0x7e, 0xc3)
		} else if !b.load(c, n, 3, false) {
			return false
		}
		if !xmm(a) {
			return b.store(a, n, 3)
		}
		if xmm(c) && (i.Op == x.MOVSS || i.Op == x.MOVSD_XMM) {
			b.prefix(n, 0)
			b.add(0x89, 0x9f)
			b.u32(uint32(unsafe.Offsetof(x86.CPU{}.XMM)) + uint32(d-x.X0)*16)
			return true
		}
		b.add(0x66)
		b.prefix(n, 0)
		b.add(0x0f, 0x6e, 0xc3)
		b.xmmMem(d, 0x7f, 0)
		return true
	case x.MOVDQA, x.MOVAPS, x.MOVAPD:
		if i.MemBytes != 0 {
			b.add(0x41, 0xf6, 0xc0, 15, 0x74, 0)
			at := len(b.code) - 1
			b.imm(2, b.pc)
			b.retire(b.count)
			b.code[at] = byte(len(b.code) - at - 1)
		}
		fallthrough
	case x.MOVDQU, x.MOVUPS, x.MOVUPD:
		if xmm(c) {
			b.xmmMem(src, 0x6f, 0)
		} else {
			b.add(0xf3, 0x41, 0x0f, 0x6f, 0x03)
		}
		if xmm(a) {
			b.xmmMem(d, 0x7f, 0)
		} else {
			b.add(0xf3, 0x41, 0x0f, 0x7f, 0x03)
		}
		return true
	case x.PMOVMSKB, x.MOVMSKPS, x.MOVMSKPD:
		if !xmm(c) {
			return false
		}
		b.xmmMem(src, 0x6f, 0)
		if i.Op != x.MOVMSKPS {
			b.add(0x66)
		}
		if i.Op == x.PMOVMSKB {
			b.add(0x0f, 0xd7, 0xd8)
		} else {
			b.add(0x0f, 0x50, 0xd8)
		}
		return b.store(a, widthOf(i, a), 3)
	}
	if !xmm(a) {
		return false
	}
	b.xmmMem(d, 0x6f, 0)
	if imm, ok := c.(x.Imm); ok {
		var op, mod byte
		switch i.Op {
		case x.PSLLDQ:
			op, mod = 0x73, 0xf8
		case x.PSRLDQ:
			op, mod = 0x73, 0xd8
		case x.PSLLD:
			op, mod = 0x72, 0xf0
		case x.PSLLQ:
			op, mod = 0x73, 0xf0
		case x.PSRLD:
			op, mod = 0x72, 0xd0
		case x.PSRLQ:
			op, mod = 0x73, 0xd0
		case x.PSRAD:
			op, mod = 0x72, 0xe0
		default:
			return false
		}
		b.add(0x66, 0x0f, op, mod, byte(imm))
	} else {
		if xmm(c) {
			b.xmmMem(src, 0x6f, 1)
		} else if i.MemBytes == 16 {
			b.add(0xf3, 0x41, 0x0f, 0x6f, 0x0b)
		} else {
			return false
		}
		var op byte
		switch i.Op {
		case x.XORPS, x.XORPD, x.PXOR:
			op = 0xef
		case x.ORPS, x.ORPD, x.POR:
			op = 0xeb
		case x.ANDPS, x.ANDPD, x.PAND:
			op = 0xdb
		case x.ANDNPS, x.ANDNPD, x.PANDN:
			op = 0xdf
		case x.PADDB:
			op = 0xfc
		case x.PADDW:
			op = 0xfd
		case x.PADDD:
			op = 0xfe
		case x.PADDQ:
			op = 0xd4
		case x.PSUBB:
			op = 0xf8
		case x.PSUBW:
			op = 0xf9
		case x.PSUBD:
			op = 0xfa
		case x.PSUBQ:
			op = 0xfb
		case x.PCMPEQB:
			op = 0x74
		case x.PCMPEQW:
			op = 0x75
		case x.PCMPEQD:
			op = 0x76
		case x.PCMPGTB:
			op = 0x64
		case x.PCMPGTW:
			op = 0x65
		case x.PCMPGTD:
			op = 0x66
		case x.PUNPCKLBW:
			op = 0x60
		case x.PUNPCKLWD:
			op = 0x61
		case x.PUNPCKLDQ, x.UNPCKLPS:
			op = 0x62
		case x.PUNPCKLQDQ, x.UNPCKLPD:
			op = 0x6c
		case x.PSHUFD:
			op = 0x70
		case x.SHUFPS:
			op = 0xc6
		default:
			return false
		}
		if i.Op != x.SHUFPS {
			b.add(0x66)
		}
		b.add(0x0f, op, 0xc1)
		if imm, ok := i.Args[2].(x.Imm); ok {
			b.add(byte(imm))
		}
	}
	b.xmmMem(d, 0x7f, 0)
	return true
}

// A failed guard returns before the current instruction and leaves its state
// available to the interpreter, even in the middle of a chained block.
func (b *emitter) require(cc byte) {
	b.add(0x70|cc, 0)
	hit := len(b.code) - 1
	b.imm(2, b.pc)
	b.retire(b.count)
	b.code[hit] = byte(len(b.code) - hit - 1)
	b.flagsLive = false
}

// Sortable integer keys handle subnormals and signed zero independently of
// host MXCSR. Let the interpreter handle unordered comparisons and exceptions.
func (b *emitter) compareFloat(i *x.Inst) bool {
	single := i.Op == x.COMISS || i.Op == x.UCOMISS
	b.add(0x49, 0xba)
	inf := uint64(0xffe0000000000000)
	if single {
		inf = 0xff00000000000000
	}
	b.code = binary.LittleEndian.AppendUint64(b.code, inf)
	for j, reg := range [...]byte{3, 1} {
		if single {
			b.add(0x40)
		} else {
			b.add(0x48)
		}
		if r, ok := i.Args[j].(x.Reg); ok {
			b.add(0x8b, 0x87|reg<<3)
			b.u32(uint32(unsafe.Offsetof(x86.CPU{}.XMM)) + uint32(r-x.X0)*16)
		} else {
			b.code[len(b.code)-1] |= 1
			b.add(0x8b, 0x03|reg<<3)
		}
		if single {
			b.add(0x48, 0xc1, 0xe0|reg, 32)
		}
		b.add(0x49, 0x89, 0xc0|reg<<3, 0x49, 0xd1, 0xe0, 0x4d, 0x39, 0xd0)
		b.require(6) // abs(value) <= infinity
		b.add(0x48, 0x85, 0xc0|reg<<3|reg, 0x78, 7)
		b.add(0x48, 0x0f, 0xba, 0xe8|reg, 63, 0xeb, 3) // +value: set sign bit
		b.add(0x48, 0xf7, 0xd8|reg)                    // -value: negate encoded bits
	}
	b.add(0x48, 0x39, 0xcb, 0x9f, 0x25)
	b.u32(0x4100) // cmp rbx,rcx; retain ZF and CF
	return true
}

const (
	statusHigh = uint32(unsafe.Offsetof(x86.CPU{}.FSW)) + 1
	tags       = uint32(unsafe.Offsetof(x86.CPU{}.FTW))
	stackBase  = uint32(unsafe.Offsetof(x86.CPU{}.ST))
)

// Keep the x87 stack in guest memory. R8 addresses ST(0), CX is its physical index.
func (b *emitter) fpTop() {
	b.add(0x0f, 0xb6, 0x8f)
	b.u32(statusHigh)
	b.add(0xc1, 0xe9, 3, 0x83, 0xe1, 7)
	b.fpAddress()
}

func (b *emitter) fpAddress() {
	b.add(0x4c, 0x8d, 0x04, 0x89, 0x4e, 0x8d, 0x84, 0x47) // r8 = di + 10*cx + stackBase
	b.u32(stackBase)
}

// Change TOP and the physical tag without disturbing any status bits.
func (b *emitter) fpStack(push bool) {
	if push {
		b.add(0x0f, 0xb6, 0x8f)
		b.u32(statusHigh)
		b.add(0xc1, 0xe9, 3, 0xff, 0xc9, 0x83, 0xe1, 7)
	}
	b.add(0x44, 0x0f, 0xb6, 0x87)
	b.u32(tags)
	if push {
		b.add(0x41, 0x0f, 0xab, 0xc8)
	} else {
		b.add(0x41, 0x0f, 0xb3, 0xc8)
	}
	b.add(0x44, 0x88, 0x87)
	b.u32(tags)
	if !push {
		b.add(0xff, 0xc1, 0x83, 0xe1, 7)
	}
	b.add(0x44, 0x8d, 0x04, 0xcd, 0, 0, 0, 0) // r8d = cx << 3
	b.add(0x80, 0xa7)
	b.u32(statusHigh)
	b.add(0xc7)
	b.add(0x44, 0x08, 0x87)
	b.u32(statusHigh)
	if push {
		b.fpAddress()
		b.add(0x49, 0x89, 0x18, 0x66, 0x41, 0x89, 0x50, 8)
	}
}

// R8 = ST(0), R9 = ST(i), CX = TOP, R10D = physical index of ST(i).
func (b *emitter) fpPair(i byte) {
	b.fpTop()
	b.add(0x44, 0x8d, 0x51, i, 0x41, 0x83, 0xe2, 7)
	b.add(0x4f, 0x8d, 0x0c, 0x92, 0x4e, 0x8d, 0x8c, 0x4f)
	b.u32(stackBase)
}

func (b *emitter) fpNearest64() {
	b.add(0x80, 0xbf)
	b.u32(uint32(unsafe.Offsetof(x86.CPU{}.FCW)) + 1)
	b.add(3)
	b.require(4)
}

func (b *emitter) extended(i *x.Inst) bool {
	a := i.Args[0]
	b.flagsLive = false
	switch i.Op {
	case x.FADD:
		if a != x.F0 || i.Args[1] != x.F0 {
			return false
		}
		// Doubling a finite normal changes only its exponent.
		b.fpNearest64()
		b.fpTop()
		b.add(0x41, 0x80, 0x78, 7, 0)
		b.require(8)
		b.add(0x41, 0x0f, 0xb7, 0x50, 8, 0x81, 0xe2)
		b.u32(32767)
		b.add(0xff, 0xca, 0x81, 0xfa)
		b.u32(32764)
		b.require(6)
		b.add(0x66, 0x41, 0xff, 0x40, 8)
		return true
	case x.FSUBP:
		if a != x.F1 || i.Args[1] != x.F0 {
			return false
		}
		// Equal finite operands cancel exactly at round-to-nearest.
		b.fpNearest64()
		b.fpPair(1)
		b.add(0x41, 0x0f, 0xb7, 0x50, 8, 0x66, 0x41, 0x3b, 0x51, 8)
		b.require(4)
		b.add(0x81, 0xe2)
		b.u32(32767)
		b.add(0x81, 0xfa)
		b.u32(32767)
		b.require(5)
		b.add(0x49, 0x8b, 0x18, 0x49, 0x3b, 0x19)
		b.require(4)
		b.add(0x31, 0xd2, 0x49, 0x89, 0x11, 0x66, 0x41, 0x89, 0x51, 8)
		b.fpStack(false)
		return true
	case x.FCOMI, x.FUCOMI, x.FCOMIP, x.FUCOMIP:
		if a != x.F0 || i.Args[1] != x.F1 {
			return false
		}
		// Compare a finite value against signed zero.
		b.fpPair(1)
		b.add(0x41, 0x0f, 0xb7, 0x51, 8, 0x81, 0xe2)
		b.u32(32767)
		b.add(0x49, 0x0b, 0x11)
		b.require(4)
		b.add(0x41, 0x0f, 0xb7, 0x50, 8, 0x89, 0xd3, 0x81, 0xe3)
		b.u32(32767)
		b.add(0x81, 0xfb)
		b.u32(32767)
		b.require(5)
		b.add(0x89, 0xd0, 0xc1, 0xe8, 15, 0xc1, 0xe0, 8)
		b.imm(2, 0x4000)
		b.add(0x49, 0x83, 0x38, 0, 0x0f, 0x44, 0xc2)
		if i.Op == x.FCOMIP || i.Op == x.FUCOMIP {
			b.fpStack(false)
		}
		return true
	case x.FLD1, x.FLDZ:
		if i.Op == x.FLD1 {
			b.imm(3, 1<<63)
			b.imm(2, 0x3fff)
		} else {
			b.imm(3, 0)
			b.imm(2, 0)
		}
		b.fpStack(true)
		return true
	case x.FMULP:
		if a != x.F1 || i.Args[1] != x.F0 {
			return false
		}
		b.fpMultiply()
		return true
	}
	mem, ok := a.(x.Mem)
	if !ok {
		if i.Op == x.FXCH || i.Op == x.FST || i.Op == x.FSTP {
			r, ok := a.(x.Reg)
			if !ok || r < x.F0 || r > x.F7 {
				return false
			}
			b.fpPair(byte(r - x.F0))
			b.add(0x49, 0x8b, 0x18, 0x41, 0x0f, 0xb7, 0x50, 8)
			if i.Op == x.FXCH {
				b.add(0x4d, 0x8b, 0x19, 0x4d, 0x89, 0x18)
				b.add(0x45, 0x0f, 0xb7, 0x59, 8, 0x66, 0x45, 0x89, 0x58, 8)
			} else {
				b.add(0x44, 0x0f, 0xb6, 0x9f)
				b.u32(tags)
				b.add(0x45, 0x0f, 0xab, 0xd3, 0x44, 0x88, 0x9f)
				b.u32(tags)
			}
			b.add(0x49, 0x89, 0x19, 0x66, 0x41, 0x89, 0x51, 8)
			if i.Op == x.FSTP {
				b.fpStack(false)
			}
			return true
		}
		if i.Op == x.FLD && a == x.F0 {
			b.fpTop()
			b.add(0x49, 0x8b, 0x18, 0x41, 0x0f, 0xb7, 0x50, 8)
			b.fpStack(true)
			return true
		}
		return false
	}
	switch i.Op {
	case x.FLDCW, x.FNSTCW:
		if !b.memory(mem, i.AddrSize, 2, i.Op == x.FNSTCW) {
			return false
		}
		cw := uint32(unsafe.Offsetof(x86.CPU{}.FCW))
		if i.Op == x.FLDCW {
			b.add(0x41, 0x0f, 0xb7, 0x13, 0x66, 0x89, 0x97)
			b.u32(cw)
		} else {
			b.add(0x0f, 0xb7, 0x97)
			b.u32(cw)
			b.add(0x66, 0x41, 0x89, 0x13)
		}
		return true
	case x.FISTP, x.FISTTP:
		if i.MemBytes != 8 || !b.memory(mem, i.AddrSize, 8, true) {
			return false
		}
		if i.Op == x.FISTP {
			b.add(0x0f, 0xb6, 0x97)
			b.u32(uint32(unsafe.Offsetof(x86.CPU{}.FCW)) + 1)
			b.add(0x83, 0xe2, 12, 0x83, 0xfa, 12)
			b.require(4)
		}
		// Truncation to a signed integer with exponent in [0, 62].
		b.fpTop()
		b.add(0x41, 0x89, 0xc9, 0x41, 0x0f, 0xb7, 0x50, 8, 0x41, 0x89, 0xd2, 0x41, 0x81, 0xe2)
		b.u32(32767)
		b.imm(1, 16446)
		b.add(0x44, 0x29, 0xd1, 0x8d, 0x59, 0xff, 0x83, 0xfb, 62)
		b.require(6)
		b.add(0x49, 0x8b, 0x18, 0x48, 0xd3, 0xeb, 0x66, 0x85, 0xd2, 0x79, 3, 0x48, 0xf7, 0xdb)
		b.add(0x49, 0x89, 0x1b, 0x44, 0x89, 0xc9)
		b.fpStack(false)
		return true
	}
	n := i.MemBytes
	if n == 0 {
		n = 10
	}
	store := i.Op == x.FSTP || i.Op == x.FST
	if !b.memory(mem, i.AddrSize, n, store) {
		return false
	}
	if store {
		b.fpTop()
		b.add(0x49, 0x8b, 0x18, 0x41, 0x0f, 0xb7, 0x50, 8)
		switch n {
		case 10:
			b.add(0x49, 0x89, 0x1b, 0x66, 0x41, 0x89, 0x53, 8)
		case 8:
			b.fpStore64()
		default:
			return false
		}
		if i.Op == x.FSTP {
			b.fpStack(false)
		}
		return true
	}
	switch {
	case i.Op == x.FILD:
		if !b.load(a, n, 3, true) {
			return false
		}
		// Magnitude in BX, sign in DX, exponent from the leading bit.
		b.add(0x48, 0x89, 0xda, 0x48, 0xc1, 0xfa, 63, 0x48, 0x31, 0xd3, 0x48, 0x29, 0xd3)
		b.add(0x81, 0xe2)
		b.u32(0x8000)
		b.add(0x48, 0x0f, 0xbd, 0xcb, 0x74, 13)
		b.add(0x8d, 0x94, 0x11)
		b.u32(16383)
		b.add(0x83, 0xf1, 63, 0x48, 0xd3, 0xe3)
	case n == 10:
		b.add(0x49, 0x8b, 0x1b, 0x41, 0x0f, 0xb7, 0x53, 8)
	case n == 8:
		b.add(0x49, 0x8b, 0x1b, 0x48, 0x89, 0xda, 0x48, 0xc1, 0xea, 52)
		b.add(0x81, 0xe2)
		b.u32(2047)
		b.add(0xff, 0xca, 0x81, 0xfa)
		b.u32(2045)
		b.require(6)
		b.add(0x81, 0xc2)
		b.u32(15361)
		b.add(0x48, 0x89, 0xd9, 0x48, 0xc1, 0xe9, 48, 0x81, 0xe1)
		b.u32(0x8000)
		b.add(0x09, 0xca, 0x48, 0xc1, 0xe3, 11, 0x48, 0x0f, 0xba, 0xeb, 63)
	default:
		return false
	}
	b.fpStack(true)
	return true
}

// Round a normal extended significand to 53 bits with ties to even. Adding
// the retained integer bit into exponent-1 also propagates a rounding carry.
func (b *emitter) fpStore64() {
	b.add(0x41, 0x89, 0xd1, 0x41, 0x81, 0xe1)
	b.u32(0x8000)
	b.add(0x49, 0xc1, 0xe1, 48)
	b.add(0x81, 0xe2)
	b.u32(0x7fff)
	b.add(0x81, 0xea)
	b.u32(15361)
	b.add(0x81, 0xfa)
	b.u32(2045)
	b.require(6)
	b.add(0x48, 0x85, 0xdb)
	b.require(8)
	b.add(0x48, 0xc1, 0xe2, 52, 0x4c, 0x09, 0xca)
	b.add(0x49, 0x89, 0xd8, 0x49, 0xc1, 0xe8, 11)
	b.add(0x81, 0xe3)
	b.u32(2047)
	b.add(0x81, 0xfb)
	b.u32(1024)
	b.add(0x72, 11, 0x77, 6, 0x41, 0xf6, 0xc0, 1, 0x74, 3, 0x49, 0xff, 0xc0)
	b.add(0x4c, 0x01, 0xc2, 0x49, 0x89, 0x13)
}

// FMULP of two normal finite numbers uses an exact 128-bit product. Other
// precision modes, special values and boundary exponents use the interpreter.
func (b *emitter) fpMultiply() {
	b.fpNearest64()
	b.fpPair(1)
	b.add(0x45, 0x0f, 0xb7, 0x50, 8, 0x41, 0x0f, 0xb7, 0x51, 8)
	b.add(0x44, 0x89, 0xd3, 0x31, 0xd3, 0x81, 0xe3)
	b.u32(0x8000)
	b.add(0x41, 0x81, 0xe2)
	b.u32(0x7fff)
	b.add(0x41, 0xff, 0xca, 0x41, 0x81, 0xfa)
	b.u32(0x7ffd)
	b.require(6)
	b.add(0x81, 0xe2)
	b.u32(0x7fff)
	b.add(0xff, 0xca, 0x81, 0xfa)
	b.u32(0x7ffd)
	b.require(6)
	b.add(0x45, 0x8d, 0x94, 0x12)
	b.u32(0xffffc004) // r10d = e1 + e2 - 16382
	b.add(0x41, 0x8d, 0x52, 0xfe, 0x81, 0xfa)
	b.u32(32763)
	b.require(6)
	b.add(0x41, 0x09, 0xda)
	b.add(0x41, 0x80, 0x78, 7, 0)
	b.require(8)
	b.add(0x41, 0x80, 0x79, 7, 0)
	b.require(8)
	b.add(0x89, 0xc3, 0x49, 0x8b, 0x00, 0x49, 0xf7, 0x21) // preserve packed flags; dx:ax = m1*m2
	b.add(0x48, 0x85, 0xd2, 0x78, 11)
	b.add(0x48, 0x0f, 0xa4, 0xc2, 1, 0x48, 0xd1, 0xe0, 0x41, 0xff, 0xca) // normalize
	b.add(0x49, 0xbb)
	b.code = binary.LittleEndian.AppendUint64(b.code, 1<<63)
	b.add(0x4c, 0x39, 0xd8, 0x72, 18, 0x77, 5, 0xf6, 0xc2, 1, 0x74, 11)
	b.add(0x48, 0xff, 0xc2, 0x75, 6, 0x4c, 0x89, 0xda, 0x41, 0xff, 0xc2)
	b.add(0x89, 0xd8, 0x49, 0x89, 0x11, 0x66, 0x45, 0x89, 0x51, 8)
	b.fpStack(false)
}

// A single string iteration is a schedulable instruction. REP byte strings
// already have a page-at-a-time interpreter path, so defer those to it.
func (b *emitter) stringOp(i *x.Inst) bool {
	if i.AddrSize != 64 {
		return false
	}
	repeat := false
	for _, p := range i.Prefix {
		if p == 0 {
			break
		}
		if byte(p) == 0xf2 || byte(p) == 0xf3 {
			repeat = true
		}
	}
	n := i.DataSize / 8
	if i.Opcode>>24&1 == 0 {
		n = 1
	}
	if repeat {
		if n == 1 {
			return false
		}
		b.add(0x48, 0x83, 0x7f, 8, 0, 0x75, 0)
		at := len(b.code) - 1
		b.imm(2, b.next)
		b.retire(b.count + 1)
		b.code[at] = byte(len(b.code) - at - 1)
	}
	src, move := i.Args[1].(x.Mem)
	if move && !b.memory(src, 64, n, false) {
		return false
	}
	if !b.load(i.Args[1], n, 3, false) || !b.memory(i.Args[0].(x.Mem), 64, n, true) || !b.store(i.Args[0], n, 3) {
		return false
	}
	b.imm(2, uint64(n))
	b.imm(1, uint64(-n))
	b.add(0xf6, 0x87)
	b.u32(uint32(unsafe.Offsetof(x86.CPU{}.RFLAGS)) + 1)
	b.add(4)
	b.add(0x48, 0x0f, 0x45, 0xd1) // DF ? -n : n
	b.add(0x48, 0x01, 0x57, 56)
	if move {
		b.add(0x48, 0x01, 0x57, 48)
	}
	if repeat {
		b.imm(2, b.next)
		b.imm(1, b.pc)
		b.add(0x48, 0xff, 0x4f, 8, 0x48, 0x0f, 0x45, 0xd1)
		b.end = true
	}
	return true
}

// Only straight-line, nonfaulting operations can discard a previous result.
func replacesFlags(i *x.Inst) bool {
	if i.MemBytes != 0 {
		return false
	}
	switch i.Op {
	case x.ADD, x.SUB, x.AND, x.OR, x.XOR, x.TEST, x.CMP, x.NEG:
		a, ok := i.Args[0].(x.Reg)
		if !ok || a < x.AL || a > x.R15 {
			return false
		}
		switch c := i.Args[1].(type) {
		case x.Reg:
			return c >= x.AL && c <= x.R15
		case x.Imm:
			return true
		}
		return i.Op == x.NEG
	}
	return false
}

// A back edge to the current block needs neither a hash lookup nor a call.
// Charge this iteration before starting the next one and keep room for both.
func (b *emitter) backedge(cc byte) {
	n := byte(b.count + 1)
	b.add(0x70|(cc^1), 0)
	done := len(b.code) - 1
	b.add(0x4d, 0x8d, 0x44, 0x24, 2*n) // r8 = retired + 2*n
	b.add(0x4c, 0x3b, 0x86)
	b.u32(uint32(unsafe.Offsetof(tlb{}.budget)))
	b.add(0x77, 12)
	b.add(0x49, 0x83, 0xc4, n, 0x49, 0xff, 0xc5, 0xe9)
	b.u32(uint32(b.start - len(b.code) - 4))
	b.imm(2, b.first)
	b.retire(int(n))
	b.code[done] = byte(len(b.code) - done - 1)
	b.imm(2, b.next)
	b.end = true
}

// Use sign-extended immediates directly. CMP and TEST can read their
// destination in place without allocating a temporary host register.
func (b *emitter) immediateALU(a x.Arg, n int, op byte, v x.Imm) bool {
	var rex, off byte
	mode := byte(0xc3)
	if op == 0x38 || op == 0x84 {
		if r, ok := a.(x.Reg); ok {
			off, _ = gpr(r)
			mode = 0x47
		} else {
			mode = 3
			rex = 1
		}
	} else if !b.load(a, n, 3, false) {
		return false
	}
	b.prefix(n, rex)
	short := n == 1 || op != 0x84 && x.Imm(int8(v)) == v
	if op == 0x84 {
		if n == 1 {
			b.add(0xf6)
		} else {
			b.add(0xf7)
		}
	} else {
		mode |= op
		if n == 1 {
			b.add(0x80)
		} else if short {
			b.add(0x83)
		} else {
			b.add(0x81)
		}
	}
	b.add(mode)
	if mode&0xc0 == 0x40 {
		b.add(off)
	}
	switch {
	case short:
		b.add(byte(v))
	case n == 2:
		b.code = binary.LittleEndian.AppendUint16(b.code, uint16(v))
	default:
		b.u32(uint32(v))
	}
	return true
}

func (b *emitter) exit(pc uint64, n int) {
	b.jump(pc, n)
	b.imm(2, pc)
	b.retire(n)
}
func (b *emitter) jump(pc uint64, n int) {
	if pc>>12 != b.first>>12 || b.entry == 0 {
		return
	}
	to := b.targets[uint16(pc&4095)]
	if to.entry == 0 || to.count == 0 || n+int(to.count) > 127 {
		return
	}
	// Direct links stay on this page and inside the current arena.
	// The remaining budget must cover the complete destination block.
	// R12 holds the number of instructions retired by earlier blocks.
	mark := len(b.code)
	b.add(0x4d, 0x8d, 0x44, 0x24, byte(n)+to.count)
	b.add(0x4c, 0x3b, 0x86)
	b.u32(uint32(unsafe.Offsetof(tlb{}.budget)))
	b.add(0x77, 12, 0x49, 0x83, 0xc4, byte(n), 0x49, 0xff, 0xc5, 0xe9)
	delta := int64(to.entry - b.entry - uintptr(len(b.code)+4))
	if int64(int32(delta)) != delta {
		b.code = b.code[:mark]
		return
	}
	b.u32(uint32(delta))
}

// Register moves can separate a flag producer from the operation
// replacing its flags. Stop at any potential side exit or consumer.
func overwritten(block []insn) bool {
	for j := range block {
		i := &block[j].inst
		if replacesFlags(i) {
			return true
		}
		if i.MemBytes != 0 {
			return false
		}
		switch i.Op {
		case x.MOV, x.MOVZX, x.MOVSX, x.MOVSXD:
			if _, w := gprarg(i.Args[0]); w == 0 {
				return false
			}
			if _, ok := i.Args[1].(x.Imm); !ok {
				if _, w := gprarg(i.Args[1]); w == 0 {
					return false
				}
			}
		case x.NOP:
		default:
			return false
		}
	}
	return false
}
func gprarg(arg x.Arg) (byte, int) {
	r, _ := arg.(x.Reg)
	return gpr(r)
}

// amd64 translations remain immutable, including under Rosetta.
func (*Engine) resolve(*codePage, uint16, block) {}
