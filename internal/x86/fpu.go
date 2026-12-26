package x86

import (
	"cmp"
	"math"

	x "golang.org/x/arch/x86/x86asm"
)

func (c *CPU) top() int     { return int(c.FSW>>11) & 7 }
func (c *CPU) setTop(v int) { c.FSW = c.FSW&^0x3800 | uint16(v&7)<<11 }
func (c *CPU) pushFP(v extended) {
	c.setTop(c.top() - 1)
	c.FTW |= 1 << c.top()
	c.ST[c.top()] = v
}
func (c *CPU) popFP() {
	c.FTW &^= 1 << c.top()
	c.setTop(c.top() + 1)
}

func (s *instruction) readFP(a x.Arg) extended {
	if r, ok := a.(x.Reg); ok {
		return s.ST[(s.top()+int(r-x.F0))&7]
	}
	addr := s.addr(a.(x.Mem))
	n := s.MemBytes
	if n == 0 {
		n = 10
	}
	if !s.m.Read(addr, s.scratch[:n]) {
		s.err = ErrFault
		return extended{}
	}
	switch s.Op {
	case x.FILD, x.FIADD, x.FISUB, x.FISUBR, x.FIMUL, x.FIDIV, x.FIDIVR, x.FICOM, x.FICOMP:
		v := signed(get(s.scratch[:n]), 8*n)
		return extInteger(v)
	}
	if n == 10 {
		return extended(s.scratch[:10])
	}
	return extFloat(readFP(s.scratch[:n]))
}

func (s *instruction) storeFP(a x.Arg, v extended) {
	if r, ok := a.(x.Reg); ok {
		idx := (s.top() + int(r-x.F0)) & 7
		s.ST[idx] = v
		s.FTW |= 1 << idx
		return
	}
	addr := s.addr(a.(x.Mem))
	n := s.MemBytes
	if n == 0 {
		n = 10
	}
	b := s.scratch[:n]
	switch s.Op {
	case x.FIST, x.FISTP, x.FISTTP:
		mode := s.FCW >> 10
		if s.Op == x.FISTTP {
			mode = 3
		}
		value, valid := extSigned(v, 8*n, mode)
		put(b, value)
		s.storeBytes(addr, b)
		if s.err == nil && !valid {
			s.FSW |= 1
		}
		return
	}
	if n == 10 {
		copy(b, v[:])
	} else {
		writeFP(b, extDouble(v))
	}
	s.storeBytes(addr, b)
}

func compareExtended(a, b extended) uint64 {
	ma, mb := le.Uint64(a[:]), le.Uint64(b[:])
	ea, eb := le.Uint16(a[8:]), le.Uint16(b[8:])
	if (ma&mb)>>63 != 0 && ea&0x7fff != 0x7fff && eb&0x7fff != 0x7fff && ea&0x7fff != 0 && eb&0x7fff != 0 {
		if ea>>15 != eb>>15 {
			return uint64(ea >> 15)
		}
		order := cmp.Compare(ea, eb)
		if order == 0 {
			order = cmp.Compare(ma, mb)
		}
		if ea>>15 != 0 {
			order = -order
		}
		return fpFlags(float64(order), 0)
	}
	l, r := extBig(a), extBig(b)
	if l == nil || r == nil {
		return ZF | CF | PF
	}
	return fpFlags(float64(l.Cmp(r)), 0)
}

func (s *instruction) fpCompare() {
	a, b := s.ST[s.top()], extended{}
	switch {
	case s.Args[1] != nil:
		b = s.readFP(s.Args[1])
	case s.Args[0] != nil:
		b = s.readFP(s.Args[0])
	case s.Op != x.FTST:
		b = s.ST[(s.top()+1)&7]
	}
	if s.err != nil {
		return
	}
	flags := compareExtended(a, b)
	switch s.Op {
	case x.FCOMI, x.FCOMIP, x.FUCOMI, x.FUCOMIP:
		s.RFLAGS = s.RFLAGS&^arithmeticFlags | flags
	default:
		s.FSW = s.FSW&^0x4700 | uint16(flags)<<8
	}
	switch s.Op {
	case x.FCOMPP, x.FUCOMPP:
		s.popFP()
		s.popFP()
	case x.FCOMP, x.FICOMP, x.FCOMIP, x.FUCOMP, x.FUCOMIP:
		s.popFP()
	}
}

func (s *instruction) fp87() {
	a, b := s.Args[0], s.Args[1]
	st0, st1 := &s.ST[s.top()], &s.ST[(s.top()+1)&7]
	switch s.Op {
	case x.FNINIT:
		s.FSW, s.FCW, s.FTW = 0, 0x37f, 0
	case x.FNCLEX:
		s.FSW &^= 0x80ff
	case x.FNSTSW:
		s.write(a, uint64(s.FSW))
	case x.FNSTCW:
		s.write(a, uint64(s.FCW))
	case x.FLDCW:
		v := s.read(a)
		if s.err == nil {
			s.FCW = uint16(v)
		}
	case x.FNSTENV, x.FLDENV, x.FNSAVE, x.FRSTOR, x.FXSAVE, x.FXSAVE64, x.FXRSTOR, x.FXRSTOR64:
		s.fenv()
	case x.FINCSTP:
		s.setTop(s.top() + 1)
	case x.FDECSTP:
		s.setTop(s.top() - 1)
	case x.FFREE, x.FFREEP:
		s.FTW &^= 1 << ((s.top() + int(a.(x.Reg)-x.F0)) & 7)
		if s.Op == x.FFREEP {
			s.popFP()
		}
	case x.FLD, x.FILD:
		v := s.readFP(a)
		if s.err == nil {
			s.pushFP(v)
		}
	case x.FLDZ:
		s.pushFP(extended{})
	case x.FLD1:
		s.pushFP(extFloat(1))
	case x.FLDPI, x.FLDL2E, x.FLDLG2, x.FLDL2T, x.FLDLN2:
		var v extended
		var m uint64
		e := uint16(0x3fff)
		switch s.Op {
		case x.FLDPI:
			m, e = 0xc90fdaa22168c235, 0x4000
		case x.FLDL2E:
			m = 0xb8aa3b295c17f0bc
		case x.FLDLG2:
			m, e = 0x9a209a84fbcff799, 0x3ffd
		case x.FLDL2T:
			m, e = 0xd49a784bcd1b8afe, 0x4000
		case x.FLDLN2:
			m, e = 0xb17217f7d1cf79ac, 0x3ffe
		}
		le.PutUint64(v[:], m)
		le.PutUint16(v[8:], e)
		s.pushFP(v)
	case x.FST, x.FSTP, x.FIST, x.FISTP, x.FISTTP:
		s.storeFP(a, *st0)
		if s.err == nil && (s.Op == x.FSTP || s.Op == x.FISTP || s.Op == x.FISTTP) {
			s.popFP()
		}
	case x.FXCH:
		other := &s.ST[(s.top()+int(a.(x.Reg)-x.F0))&7]
		*st0, *other = *other, *st0
	case x.FCHS:
		st0[9] ^= 0x80
	case x.FABS:
		st0[9] &= 0x7f
	case x.FXAM:
		s.FSW &^= 0x4700
		if st0[9]&128 != 0 {
			s.FSW |= 0x200
		}
		e := le.Uint16(st0[8:]) & 0x7fff
		switch {
		case s.FTW&(1<<s.top()) == 0:
			s.FSW |= 0x4100
		case e == 0 && le.Uint64(st0[:]) == 0:
			s.FSW |= 0x4000
		case e == 0:
			s.FSW |= 0x4400
		case e == 0x7fff && le.Uint64(st0[:]) == 1<<63:
			s.FSW |= 0x500
		case e == 0x7fff:
			s.FSW |= 0x100
		default:
			s.FSW |= 0x400
		}
	case x.FCMOVB, x.FCMOVE, x.FCMOVBE, x.FCMOVU, x.FCMOVNB, x.FCMOVNE, x.FCMOVNBE, x.FCMOVNU:
		var f uint64
		switch s.Op {
		case x.FCMOVB, x.FCMOVNB:
			f = CF
		case x.FCMOVE, x.FCMOVNE:
			f = ZF
		case x.FCMOVBE, x.FCMOVNBE:
			f = CF | ZF
		default:
			f = PF
		}
		invert := s.Op == x.FCMOVNB || s.Op == x.FCMOVNE || s.Op == x.FCMOVNBE || s.Op == x.FCMOVNU
		if (s.RFLAGS&f != 0) != invert {
			*st0 = s.readFP(b)
		}
	case x.FCOM, x.FCOMP, x.FCOMPP, x.FICOM, x.FICOMP, x.FCOMI, x.FCOMIP, x.FUCOM, x.FUCOMP, x.FUCOMPP, x.FUCOMI, x.FUCOMIP, x.FTST:
		s.fpCompare()
	case x.FADD, x.FADDP, x.FIADD, x.FSUB, x.FSUBP, x.FSUBR, x.FSUBRP, x.FISUB, x.FISUBR, x.FDIV, x.FDIVP, x.FDIVR, x.FDIVRP, x.FIDIV, x.FIDIVR, x.FMUL, x.FMULP, x.FIMUL:
		dst := st0
		if b == nil {
			b = a
		} else {
			dst = &s.ST[(s.top()+int(a.(x.Reg)-x.F0))&7]
		}
		v := s.readFP(b)
		if s.err != nil {
			return
		}
		*dst = extMath(s.Op, *dst, v, s.FCW)
		switch s.Op {
		case x.FADDP, x.FSUBP, x.FSUBRP, x.FDIVP, x.FDIVRP, x.FMULP:
			s.popFP()
		}
	case x.FRNDINT:
		*st0 = extRound(*st0, s.FCW>>10)
	default:
		v, w := extDouble(*st0), extDouble(*st1)
		switch s.Op {
		case x.FSQRT:
			*st0 = extFloat(math.Sqrt(v))
		case x.FSIN:
			*st0 = extFloat(math.Sin(v))
		case x.FCOS:
			*st0 = extFloat(math.Cos(v))
		case x.FSINCOS:
			*st0 = extFloat(math.Sin(v))
			s.pushFP(extFloat(math.Cos(v)))
		case x.FPTAN:
			*st0 = extFloat(math.Tan(v))
			s.pushFP(extFloat(1))
		case x.FPATAN:
			*st1 = extFloat(math.Atan2(w, v))
			s.popFP()
		case x.FYL2X:
			*st1 = extFloat(w * math.Log2(v))
			s.popFP()
		case x.FYL2XP1:
			*st1 = extFloat(w * math.Log1p(v) * math.Log2E)
			s.popFP()
		case x.F2XM1:
			*st0 = extFloat(math.Expm1(v * math.Ln2))
		case x.FSCALE:
			p := extBig(*st0)
			if p != nil {
				*st0 = packExt(p.SetMantExp(p, int(max(-32768, min(w, 32768)))))
			}
		case x.FPREM:
			*st0 = extFloat(math.Mod(v, w))
			s.FSW &^= 1 << 10
		case x.FPREM1:
			*st0 = extFloat(math.Remainder(v, w))
			s.FSW &^= 1 << 10
		case x.FXTRACT:
			f, e := math.Frexp(v)
			*st0 = extFloat(float64(e - 1))
			s.pushFP(extFloat(f * 2))
		default:
			s.err = ErrIllegal
		}
	}
}
