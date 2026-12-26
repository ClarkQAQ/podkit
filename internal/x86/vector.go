package x86

import x "golang.org/x/arch/x86/x86asm"

type vec = [16]byte

func (s *instruction) aligned(addr uint64) bool {
	switch s.Op {
	case x.MOVAPS, x.MOVAPD, x.MOVDQA, x.MOVNTDQ, x.MOVNTPS, x.MOVNTPD:
		if addr&15 != 0 {
			s.err = ErrFault
			return false
		}
	}
	return true
}

func (s *instruction) readVec(a x.Arg) (v vec) {
	switch a := a.(type) {
	case x.Reg:
		switch {
		case a >= x.X0 && a <= x.X15:
			return s.XMM[a-x.X0]
		case a >= x.M0 && a <= x.M7:
			copy(v[:8], s.ST[a-x.M0][:8])
		default:
			le.PutUint64(v[:], s.reg(a))
		}
	case x.Mem:
		addr := s.addr(a)
		if s.aligned(addr) {
			if s.MemBytes <= 0 || s.MemBytes > 16 {
				s.err = ErrIllegal
				return
			}
			b := s.scratch[:s.MemBytes]
			if !s.m.Read(addr, b) {
				s.err = ErrFault
				return
			}
			copy(v[:], b)
		}
	case x.Imm:
		le.PutUint64(v[:], uint64(a))
	default:
		s.err = ErrIllegal
	}
	return
}

func (s *instruction) writeVec(a x.Arg, v vec) {
	if s.err != nil {
		return
	}
	switch a := a.(type) {
	case x.Reg:
		switch {
		case a >= x.X0 && a <= x.X15:
			s.XMM[a-x.X0] = v
		case a >= x.M0 && a <= x.M7:
			p := &s.ST[a-x.M0]
			copy(p[:8], v[:8])
			p[8], p[9] = 255, 255
			s.FTW = 255
		default:
			s.putReg(a, le.Uint64(v[:]))
		}
	case x.Mem:
		addr := s.addr(a)
		if s.aligned(addr) {
			if s.MemBytes <= 0 || s.MemBytes > 16 {
				s.err = ErrIllegal
				return
			}
			copy(s.scratch[:], v[:])
			s.storeBytes(addr, s.scratch[:s.MemBytes])
		}
	default:
		s.err = ErrIllegal
	}
}

func (s *instruction) vector() {
	dst, src := s.Args[0], s.Args[1]
	switch s.Op {
	case x.LDMXCSR:
		v := s.read(dst)
		if s.err == nil {
			if v>>16 != 0 {
				s.err = ErrFault
				return
			}
			s.MXCSR = uint32(v)
		}
		return
	case x.STMXCSR:
		s.write(dst, uint64(s.MXCSR))
		return
	case x.EMMS:
		s.FTW = 0
		return
	case x.MOVD, x.MOVQ, x.MOVDQA, x.MOVDQU, x.MOVAPS, x.MOVAPD, x.MOVUPS, x.MOVUPD, x.MOVSS, x.MOVSD_XMM, x.MOVNTDQ, x.MOVNTPS, x.MOVNTPD, x.MOVNTQ, x.MOVHPD, x.MOVHPS, x.MOVLPD, x.MOVLPS, x.MOVHLPS, x.MOVLHPS, x.MOVDDUP, x.MOVSLDUP, x.MOVSHDUP, x.MOVDQ2Q, x.MOVQ2DQ, x.LDDQU:
		b := s.readVec(src)
		d, reg := dst.(x.Reg)
		switch s.Op {
		case x.MOVD:
			clear(b[4:])
		case x.MOVQ, x.MOVQ2DQ:
			clear(b[8:])
		case x.MOVSS, x.MOVSD_XMM:
			if _, ok := src.(x.Reg); ok && reg {
				n := 4
				if s.Op == x.MOVSD_XMM {
					n = 8
				}
				copy(b[n:], s.XMM[d-x.X0][n:])
			}
		case x.MOVHPS, x.MOVHPD, x.MOVLHPS:
			if reg {
				copy(b[8:], b[:8])
				copy(b[:8], s.XMM[d-x.X0][:8])
			} else {
				copy(b[:8], b[8:])
			}
		case x.MOVHLPS, x.MOVLPS, x.MOVLPD:
			if s.Op == x.MOVHLPS {
				copy(b[:8], b[8:])
			}
			if reg {
				copy(b[8:], s.XMM[d-x.X0][8:])
			}
		case x.MOVDDUP:
			copy(b[8:], b[:8])
		case x.MOVSLDUP:
			copy(b[4:], b[:4])
			copy(b[12:], b[8:12])
		case x.MOVSHDUP:
			copy(b[:4], b[4:8])
			copy(b[8:], b[12:])
		}
		s.writeVec(dst, b)
		return
	case x.MOVMSKPS, x.MOVMSKPD, x.PMOVMSKB:
		b := s.readVec(src)
		n := 1
		if s.Op == x.MOVMSKPS {
			n = 4
		} else if s.Op == x.MOVMSKPD {
			n = 8
		}
		var out uint64
		for j := n - 1; j < 16; j += n {
			out |= uint64(b[j]>>7) << (j / n)
		}
		s.write(dst, out)
		return
	case x.PEXTRW, x.PEXTRB, x.PEXTRD, x.PEXTRQ, x.EXTRACTPS:
		b := s.readVec(src)
		n := element(s.Op)
		j := int(s.read(s.Args[2])) & (16/n - 1)
		s.write(dst, get(b[j*n:(j+1)*n]))
		return
	case x.PINSRW, x.PINSRB, x.PINSRD, x.PINSRQ:
		a := s.readVec(dst)
		n := element(s.Op)
		j := int(s.read(s.Args[2])) & (16/n - 1)
		put(a[j*n:(j+1)*n], s.read(src))
		s.writeVec(dst, a)
		return
	}
	if s.Op >= x.F2XM1 && s.Op <= x.FYL2XP1 {
		s.fp87()
		return
	}
	if dst == nil || src == nil {
		s.err = ErrIllegal
		return
	}
	a, b := s.readVec(dst), s.readVec(src)
	if s.err != nil {
		return
	}
	n := element(s.Op)
	size := 16
	if d, ok := dst.(x.Reg); ok && d >= x.M0 && d <= x.M7 {
		size = 8
	}
	var imm int
	if v, ok := s.Args[2].(x.Imm); ok {
		imm = int(v) & 255
	}
	var out vec
	switch s.Op {
	case x.PXOR, x.XORPS, x.XORPD, x.POR, x.ORPS, x.ORPD, x.PAND, x.ANDPS, x.ANDPD, x.PANDN, x.ANDNPS, x.ANDNPD:
		for j := range a {
			switch s.Op {
			case x.PXOR, x.XORPS, x.XORPD:
				out[j] = a[j] ^ b[j]
			case x.POR, x.ORPS, x.ORPD:
				out[j] = a[j] | b[j]
			case x.PAND, x.ANDPS, x.ANDPD:
				out[j] = a[j] & b[j]
			default:
				out[j] = b[j] &^ a[j]
			}
		}
	case x.PSHUFB:
		for j := 0; j < size; j++ {
			if b[j]&128 == 0 {
				out[j] = a[int(b[j])&(size-1)]
			}
		}
	case x.PSHUFD, x.PSHUFW, x.PSHUFLW, x.PSHUFHW, x.SHUFPS, x.SHUFPD:
		out = b
		start := 0
		if s.Op == x.PSHUFHW {
			start = 8
		}
		if s.Op == x.SHUFPD {
			copy(out[:8], a[(imm&1)*8:])
			copy(out[8:], b[(imm>>1&1)*8:])
		} else {
			for j := 0; j < 4; j++ {
				p := b[:]
				if s.Op == x.SHUFPS && j < 2 {
					p = a[:]
				}
				copy(out[start+j*n:start+(j+1)*n], p[start+n*(imm>>(2*j)&3):])
			}
		}
	case x.UNPCKHPD, x.UNPCKHPS, x.PUNPCKHBW, x.PUNPCKHWD, x.PUNPCKHDQ, x.PUNPCKHQDQ,
		x.UNPCKLPD, x.UNPCKLPS, x.PUNPCKLBW, x.PUNPCKLWD, x.PUNPCKLDQ, x.PUNPCKLQDQ:
		base := 0
		switch s.Op {
		case x.UNPCKHPD, x.UNPCKHPS, x.PUNPCKHBW, x.PUNPCKHWD, x.PUNPCKHDQ, x.PUNPCKHQDQ:
			base = size / 2
		}
		for j := 0; j < size/2; j += n {
			copy(out[j*2:j*2+n], a[base+j:])
			copy(out[j*2+n:j*2+2*n], b[base+j:])
		}
	case x.PSLLDQ, x.PSRLDQ:
		k := min(int(b[0]), 16)
		if s.Op == x.PSLLDQ {
			copy(out[k:], a[:])
		} else {
			copy(out[:], a[k:])
		}
	case x.PALIGNR:
		for j := 0; j < size; j++ {
			if j+imm < size {
				out[j] = b[j+imm]
			} else if j+imm < 2*size {
				out[j] = a[j+imm-size]
			}
		}
	case x.PACKSSWB, x.PACKUSWB, x.PACKSSDW, x.PACKUSDW:
		for j := 0; j < size; j += n {
			src := a[:]
			idx := 2 * j
			if j >= size/2 {
				src = b[:]
				idx -= size
			}
			v := signed(get(src[idx:idx+2*n]), n*16)
			put(out[j:j+n], sat(v, n*8, s.Op == x.PACKUSWB || s.Op == x.PACKUSDW))
		}
	case x.PSADBW:
		for j := 0; j < size; j += 8 {
			sum := 0
			for k := j; k < j+8; k++ {
				sum += int(max(a[k], b[k]) - min(a[k], b[k]))
			}
			le.PutUint64(out[j:], uint64(sum))
		}
	case x.PMULUDQ, x.PMULDQ:
		for j := 0; j < size; j += 8 {
			l, r := le.Uint32(a[j:]), le.Uint32(b[j:])
			v := uint64(l) * uint64(r)
			if s.Op == x.PMULDQ {
				v = uint64(int64(int32(l)) * int64(int32(r)))
			}
			le.PutUint64(out[j:], v)
		}
	case x.PMADDWD:
		for j := 0; j < size; j += 4 {
			sum := int32(0)
			for k := j; k < j+4; k += 2 {
				sum += int32(int16(le.Uint16(a[k:]))) * int32(int16(le.Uint16(b[k:])))
			}
			le.PutUint32(out[j:], uint32(sum))
		}
	default:
		if n == 0 {
			s.float(a, b, imm)
			return
		}
		count := le.Uint64(b[:])
		for j := 0; j < size; j += n {
			l, r := get(a[j:j+n]), get(b[j:j+n])
			v := s.lane(l, r, count, n*8)
			put(out[j:j+n], v)
		}
	}
	s.writeVec(dst, out)
}

func element(op x.Op) int {
	switch op {
	case x.PADDB, x.PSUBB, x.PCMPEQB, x.PCMPGTB, x.PUNPCKHBW, x.PUNPCKLBW, x.PMAXUB, x.PMINUB, x.PMAXSB, x.PMINSB, x.PAVGB, x.PADDSB, x.PADDUSB, x.PSUBSB, x.PSUBUSB, x.PACKSSWB, x.PACKUSWB, x.PEXTRB, x.PINSRB:
		return 1
	case x.PADDW, x.PSUBW, x.PCMPEQW, x.PCMPGTW, x.PUNPCKHWD, x.PUNPCKLWD, x.PMAXUW, x.PMINUW, x.PMAXSW, x.PMINSW, x.PAVGW, x.PADDSW, x.PADDUSW, x.PSUBSW, x.PSUBUSW, x.PACKSSDW, x.PACKUSDW, x.PEXTRW, x.PINSRW, x.PSLLW, x.PSRLW, x.PSRAW, x.PSHUFW, x.PSHUFLW, x.PSHUFHW, x.PMULLW, x.PMULHW, x.PMULHUW:
		return 2
	case x.PADDD, x.PSUBD, x.PCMPEQD, x.PCMPGTD, x.PUNPCKHDQ, x.PUNPCKLDQ, x.PMAXUD, x.PMINUD, x.PMAXSD, x.PMINSD, x.PEXTRD, x.PINSRD, x.EXTRACTPS, x.PSLLD, x.PSRLD, x.PSRAD, x.PSHUFD, x.SHUFPS, x.UNPCKHPS, x.UNPCKLPS, x.PMULLD:
		return 4
	case x.PADDQ, x.PSUBQ, x.PCMPEQQ, x.PCMPGTQ, x.PUNPCKHQDQ, x.PUNPCKLQDQ, x.PEXTRQ, x.PINSRQ, x.PSLLQ, x.PSRLQ, x.SHUFPD, x.UNPCKHPD, x.UNPCKLPD:
		return 8
	}
	return 0
}

func sat(v int64, n int, unsigned bool) uint64 {
	if unsigned {
		return uint64(min(max(v, 0), int64(mask(n))))
	}
	lim := int64(1) << (n - 1)
	return uint64(min(max(v, -lim), lim-1))
}

func (s *instruction) lane(a, b, count uint64, n int) uint64 {
	switch s.Op {
	case x.PADDB, x.PADDW, x.PADDD, x.PADDQ:
		return a + b
	case x.PSUBB, x.PSUBW, x.PSUBD, x.PSUBQ:
		return a - b
	case x.PADDSB, x.PADDSW:
		return sat(signed(a, n)+signed(b, n), n, false)
	case x.PSUBSB, x.PSUBSW:
		return sat(signed(a, n)-signed(b, n), n, false)
	case x.PADDUSB, x.PADDUSW:
		return min(mask(n), a+b)
	case x.PSUBUSB, x.PSUBUSW:
		return max(a, b) - b
	case x.PAVGB, x.PAVGW:
		return (a + b + 1) >> 1
	case x.PMULLW, x.PMULLD:
		return a * b
	case x.PMULHW:
		return uint64((signed(a, n) * signed(b, n)) >> 16)
	case x.PMULHUW:
		return a * b >> 16
	case x.PCMPEQB, x.PCMPEQW, x.PCMPEQD, x.PCMPEQQ:
		if a == b {
			return mask(n)
		}
	case x.PCMPGTB, x.PCMPGTW, x.PCMPGTD, x.PCMPGTQ:
		if signed(a, n) > signed(b, n) {
			return mask(n)
		}
	case x.PMINUB, x.PMINUW, x.PMINUD:
		return min(a, b)
	case x.PMAXUB, x.PMAXUW, x.PMAXUD:
		return max(a, b)
	case x.PMINSB, x.PMINSW, x.PMINSD:
		return uint64(min(signed(a, n), signed(b, n)))
	case x.PMAXSB, x.PMAXSW, x.PMAXSD:
		return uint64(max(signed(a, n), signed(b, n)))
	case x.PSLLW, x.PSLLD, x.PSLLQ:
		return a << count
	case x.PSRLW, x.PSRLD, x.PSRLQ:
		return a >> count
	case x.PSRAW, x.PSRAD:
		return uint64(signed(a, n) >> count)
	default:
		s.err = ErrIllegal
	}
	return 0
}
