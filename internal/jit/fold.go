package jit

import (
	"encoding/binary"

	"github.com/ClarkQAQ/podkit/internal/arm64"
)

// Pure integer sequences have no observable intermediate state. Bit 31 in
// the dependency masks tracks NZCV. An operand naming XZR has no dependency.
const nzcv = uint32(1) << 31

type arithmeticOp struct{ word, reads, writes uint32 }

func regMask(r uint32) uint32 { return (1 << (r & 31)) &^ nzcv }

func arithmetic(op uint32) (a arithmeticOp, ok bool) {
	d, n, m := regMask(op), regMask(op>>5), regMask(op>>16)
	a = arithmeticOp{op, n, d}
	switch {
	case op&0x7fe00000 == 0x1b000000 || op&0xff600000 == 0x9b200000:
		a.reads |= m | regMask(op>>10)
	case op&0x1f200000 == 0x0b000000:
		a.reads |= m
		if op>>29&1 != 0 {
			a.writes |= nzcv
		}
	case op&0x1f000000 == 0x0a000000:
		a.reads |= m
		if op>>29&3 == 3 {
			a.writes |= nzcv
		}
	case op&0x1f800000 == 0x11000000:
		if op>>29&1 != 0 {
			a.writes |= nzcv
		}
		// The immediate form may read or write SP.
		if n == 0 || a.writes == 0 {
			return a, false
		}
	case op&0x1f800000 == 0x12000000:
		if op>>29&3 == 3 {
			a.writes |= nzcv
		}
		if a.writes == 0 {
			return a, false
		}
	case op&0x1f800000 == 0x13000000:
		if op>>29&3 == 1 {
			a.reads |= d
		}
	case op&0x7fa00000 == 0x13800000:
		a.reads |= m
	case op&0x3fe00800 == 0x1a800000:
		a.reads |= m | nzcv
	case op&0x3fe00410 == 0x3a400000:
		a.reads |= nzcv
		if op>>11&1 == 0 {
			a.reads |= m
		}
		a.writes = nzcv
	case op&0x1f800000 == 0x12800000:
		a.reads = 0
		if op>>29&3 == 3 {
			a.reads = d
		}
	default:
		return a, false
	}
	return a, true
}

type constants struct {
	cpu                          arm64.CPU
	known, low, dirty, unchanged uint32
}

// A zero multiplicand leaves only the accumulator. A widening multiply
// reads just the low word even when the incoming X register is nonzero.
func (s *constants) canFold(a arithmeticOp) bool {
	op := a.word
	n, m := op>>5&31, op>>16&31
	if op>>24&31 == 27 {
		zero := n == 31 || m == 31 ||
			s.known>>n&1 != 0 && s.cpu.X[n] == 0 ||
			s.known>>m&1 != 0 && s.cpu.X[m] == 0
		if zero || op>>21&1 != 0 && s.low&(regMask(n)|regMask(m)) != 0 {
			a.reads = regMask(op >> 10)
		}
	}
	if a.reads&s.known&nzcv != 0 {
		// CSINC X0,XZR,XZR,cond evaluates to one for the false arm.
		test := arm64.CPU{NZCV: s.cpu.NZCV}
		_ = test.Step(0x9a9f07e0|op&0xf000, nil)
		if a.writes&nzcv != 0 {
			if test.X[0] != 0 {
				a.reads = nzcv
			}
		} else if test.X[0] != 0 {
			a.reads = regMask(m)
		} else {
			a.reads = regMask(n)
		}
	}
	return a.reads&^s.known == 0
}

// Multiword arithmetic often has zero words. Emit a guarded path only when
// the specialized sequence is materially smaller than the ordinary one.
func (b *compiler) fold() bool {
	var ops [maxInstructions]arithmeticOp
	var inputs, written, shifted uint32
	n, muls := 0, 0
	for ; n+b.n < maxInstructions; n++ {
		pos := int(b.pc%pageSize) + 4*n
		if pos >= pageSize {
			break
		}
		op := binary.LittleEndian.Uint32(b.page.data[pos:])
		a, ok := arithmetic(op)
		if !ok {
			break
		}
		if op&0x1f200000 == 0x0b000000 && op>>10&63 != 0 {
			shifted |= regMask(op>>16) &^ (inputs | written)
		}
		inputs |= a.reads &^ (written | nzcv)
		written |= a.writes
		if op>>24&31 == 27 {
			muls++
		}
		ops[n] = a
	}
	b.foldUntil = b.pc + uint64(n*4)
	if n < 16 || muls < 2 || inputs == 0 {
		return false
	}
	s := constants{known: shifted, unchanged: shifted, low: inputs &^ shifted}
	var hot, normal compiler
	// Shifted addends can use the upper word, so test those at full width.
	miss := s.guard(&hot)
	folded := 0
	for _, a := range ops[:n] {
		if !normal.emit(a.word) {
			return false
		}
		if s.canFold(a) {
			if s.cpu.Step(a.word, nil) != nil {
				return false
			}
			s.dirty |= a.writes
			s.known |= a.writes
			folded++
		} else {
			s.flush(&hot, a.reads)
			if !hot.emit(a.word) {
				return false
			}
			s.unchanged &^= a.writes
			s.known &^= a.writes
			s.dirty &^= a.writes
		}
		s.low &^= a.writes
	}
	s.flush(&hot, s.dirty)
	if folded*2 < n || len(hot.code)*4 >= len(normal.code)*3 {
		return false
	}
	b.mergeFold(&hot, &normal, miss)
	b.code = append(b.code, hot.code...)
	b.code = append(b.code, normal.code...)
	b.n += n - 1
	b.pc += uint64(n-1) * 4
	return true
}
