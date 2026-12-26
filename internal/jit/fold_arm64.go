package jit

import "math/bits"

func (s *constants) flush(b *compiler, mask uint32) {
	mask &= s.dirty
	s.dirty &^= mask
	if mask&nzcv != 0 {
		b.imm(1, s.cpu.NZCV)
		b.word(0xd51b4201) // MSR NZCV,X1
		mask &^= nzcv
	}
	for ; mask != 0; mask &= mask - 1 {
		i := uint32(bits.TrailingZeros32(mask))
		v := s.cpu.X[i]
		if s.unchanged>>i&1 != 0 && v == 0 {
			continue
		}
		s.unchanged &^= 1 << i
		r := dst(i, false)
		if v == 0 && r == 1 {
			b.word(0xf900001f | i<<10)
			continue
		}
		b.imm(r, v)
		b.save(i, r)
	}
}

func (s *constants) guard(hot *compiler) int {
	prev := uint32(31)
	for k := s.low; k != 0; k &= k - 1 {
		r := hot.src(uint32(bits.TrailingZeros32(k)), 2, false)
		hot.word(0x2a000001 | prev<<5 | r<<16)
		prev = 1
	}
	for k := s.known; k != 0; k &= k - 1 {
		r := hot.src(uint32(bits.TrailingZeros32(k)), 2, false)
		hot.word(0xaa000001 | prev<<5 | r<<16)
		prev = 1
	}
	miss := len(hot.code)
	hot.word(0)
	return miss
}

func (b *compiler) mergeFold(hot, normal *compiler, miss int) {
	hot.word(0x14000001 + uint32(len(normal.code)/4))
	hot.patch(miss, 0xb5000001)
	b.groupBase = 0
}
