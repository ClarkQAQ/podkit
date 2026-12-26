package jit

import (
	"encoding/binary"
	"math/bits"
)

// Write constants once, at the first dynamic use or the end of the region.
func (s *constants) flush(b *compiler, mask uint32) {
	mask &= s.dirty
	s.dirty &^= mask
	if mask&nzcv != 0 {
		b.setFlags(uint32(s.cpu.NZCV >> 28))
		b.flagEnd = 0
		mask &^= nzcv
	}
	loaded := false
	var last uint64
	for ; mask != 0; mask &= mask - 1 {
		i := uint32(bits.TrailingZeros32(mask))
		v := s.cpu.X[i]
		if s.unchanged>>i&1 != 0 && v == 0 {
			continue
		}
		s.unchanged &^= 1 << i
		if !loaded || last != v {
			b.imm(0, v)
			last, loaded = v, true
		}
		b.store(0, i, false)
	}
}

func (s *constants) guard(hot *compiler) int {
	hot.ins(0x31, 0xc0)
	for k := s.low; k != 0; k &= k - 1 {
		hot.regOp(false, 0x0b, 0, uint32(bits.TrailingZeros32(k)))
	}
	for k := s.known; k != 0; k &= k - 1 {
		hot.regOp(true, 0x0b, 0, uint32(bits.TrailingZeros32(k)))
	}
	hot.ins(0x0f, 0x85)
	miss := len(hot.code)
	hot.word(0)
	return miss
}

func (b *compiler) mergeFold(hot, normal *compiler, miss int) {
	hot.ins(0xe9)
	hot.word(uint32(len(normal.code)))
	binary.LittleEndian.PutUint32(hot.code[miss:], uint32(len(hot.code)-miss-4))
	b.win = memoryWindow{}
	b.flagEnd, b.stored = 0, 0
}
