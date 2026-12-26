package x86

import (
	"math/bits"

	x "golang.org/x/arch/x86/x86asm"
)

func (s *instruction) arithmetic() {
	dst, src := s.Args[0], s.Args[1]
	n := s.width(dst)
	a := s.read(dst)
	cf := s.RFLAGS & CF
	var b, r uint64
	if src != nil {
		b = s.read(src)
	}
	if s.err != nil {
		return
	}
	switch s.Op {
	case x.ADD:
		r = s.add(a, b, 0, n)
	case x.SUB:
		r = s.sub(a, b, 0, n)
	case x.ADC:
		r = s.add(a, b, cf, n)
	case x.SBB:
		r = s.sub(a, b, cf, n)
	case x.CMP:
		s.sub(a, b, 0, n)
		return
	case x.NOT:
		r = ^a
	case x.NEG:
		r = s.sub(0, a, 0, n)
	case x.INC:
		r = s.add(a, 1, 0, n)
		s.RFLAGS = s.RFLAGS&^CF | cf
	case x.DEC:
		r = s.sub(a, 1, 0, n)
		s.RFLAGS = s.RFLAGS&^CF | cf
	case x.XCHG, x.XADD:
		r = b
		if s.Op == x.XADD {
			r = s.add(a, b, 0, n)
		}
		if _, ok := dst.(x.Mem); ok {
			s.write(dst, r)
			s.write(src, a)
		} else {
			s.write(src, a)
			s.write(dst, r)
		}
		return
	case x.CMPXCHG:
		if s.sub(s.R[ax]&mask(n), a, 0, n) == 0 {
			s.write(dst, b)
		} else {
			if _, ok := dst.(x.Mem); ok {
				s.write(dst, a)
			}
			if s.err == nil {
				s.set(ax, n, a)
			}
		}
		return
	default:
		switch s.Op {
		case x.AND, x.TEST:
			r = a & b
		case x.OR:
			r = a | b
		case x.XOR:
			r = a ^ b
		}
		s.RFLAGS &^= CF | OF | AF
		s.szp(r, n)
		if s.Op == x.TEST {
			return
		}
	}
	s.write(dst, r)
}

func (s *instruction) cmpxchgPair() {
	addr := s.addr(s.Args[0].(x.Mem))
	n := s.MemBytes / 2
	if n == 8 && addr&15 != 0 {
		s.err = ErrFault
		return
	}
	b := s.scratch[:2*n]
	if !s.m.Read(addr, b) {
		s.err = ErrFault
		return
	}
	lo, hi := get(b[:n]), get(b[n:])
	match := lo == s.R[ax]&mask(n*8) && hi == s.R[dx]&mask(n*8)
	if match {
		put(b[:n], s.R[bx])
		put(b[n:], s.R[cx])
	}
	s.storeBytes(addr, b)
	if s.err != nil {
		return
	}
	s.flag(ZF, match)
	if !match {
		s.R[ax], s.R[dx] = lo, hi
	}
}

func (s *instruction) mul() {
	dst := s.Args[0]
	n := s.width(dst)
	a, b := s.R[ax]&mask(n), uint64(0)
	switch {
	case s.Args[2] != nil:
		a = s.read(s.Args[1])
		b = s.read(s.Args[2])
	case s.Args[1] != nil:
		a = s.read(dst)
		b = s.read(s.Args[1])
	default:
		b = s.read(dst)
	}
	if s.err != nil {
		return
	}
	b &= mask(n)
	hi, lo := bits.Mul64(a, b)
	if n < 64 {
		hi = lo >> n
		lo &= mask(n)
	}
	overflow := hi != 0
	if s.Op == x.IMUL {
		if signed(a, n) < 0 {
			hi -= b
		}
		if signed(b, n) < 0 {
			hi -= a
		}
		overflow = hi&mask(n) != uint64(signed(lo, n)>>63)&mask(n)
	}
	s.flag(CF|OF, overflow)
	switch {
	case s.Args[1] != nil:
		s.write(dst, lo)
	case n == 8:
		s.set(ax, 16, hi<<8|lo)
	default:
		s.set(ax, n, lo)
		s.set(dx, n, hi)
	}
}

func (s *instruction) div() {
	n := s.width(s.Args[0])
	d := s.read(s.Args[0])
	if s.err != nil {
		return
	}
	if d == 0 {
		s.err = ErrDivide
		return
	}
	hi, lo := s.R[dx]&mask(n), s.R[ax]&mask(n)
	if n == 8 {
		hi = s.R[ax] >> 8 & 255
	}
	negN, negD := false, false
	if s.Op == x.IDIV {
		negN, negD = signed(hi, n) < 0, signed(d, n) < 0
		if negD {
			d = -d & mask(n)
		}
		if negN {
			lo = -lo & mask(n)
			hi = ^hi
			if lo == 0 {
				hi++
			}
			hi &= mask(n)
		}
	}
	if hi >= d {
		s.err = ErrDivide
		return
	}
	if n < 64 {
		lo |= hi << n
		hi = 0
	}
	q, r := bits.Div64(hi, lo, d)
	if s.Op == x.IDIV {
		sign := uint64(1) << (n - 1)
		if q > sign || q == sign && negN == negD {
			s.err = ErrDivide
			return
		}
		if negN != negD {
			q = -q & mask(n)
		}
		if negN {
			r = -r
		}
	}
	if n == 8 {
		s.set(ax, 16, r<<8|q)
	} else {
		s.set(ax, n, q)
		s.set(dx, n, r)
	}
}

func (s *instruction) shift() {
	dst, src := s.Args[0], s.Args[1]
	n := s.width(dst)
	a := s.read(dst)
	var b uint64
	if s.Args[2] != nil {
		b = s.read(src)
		src = s.Args[2]
	}
	k := int(s.read(src) & 63)
	if n != 64 {
		k &= 31
	}
	if s.err != nil {
		return
	}
	if k == 0 {
		s.write(dst, a)
		return
	}
	sign := uint64(1) << (n - 1)
	r := a
	var cf, of bool
	switch s.Op {
	case x.RCL, x.RCR:
		cf = s.RFLAGS&CF != 0
		for j := k % (n + 1); j > 0; j-- {
			var carry uint64
			if cf {
				carry = 1
			}
			if s.Op == x.RCL {
				cf, r = r&sign != 0, r<<1|carry
			} else {
				cf, r = r&1 != 0, r>>1|carry*sign
			}
		}
		of = (r&sign != 0) != cf
		if s.Op == x.RCR {
			of = (r^r<<1)&sign != 0
		}
	case x.ROL:
		k %= n
		r = a<<k | a>>(n-k)
		cf = r&1 != 0
		of = (r&sign != 0) != cf
	case x.ROR:
		k %= n
		r = a>>k | a<<(n-k)
		cf = r&sign != 0
		of = (r^r<<1)&sign != 0
	default:
		switch s.Op {
		case x.SHL, x.SHLD:
			r = a << k
			cf = k <= n && a>>(n-k)&1 != 0
			if s.Op == x.SHLD {
				if k <= n {
					r |= b >> (n - k)
				} else {
					r = b<<(k-n) | a>>(2*n-k)
					cf = b>>(2*n-k)&1 != 0
				}
			}
		case x.SHR, x.SHRD:
			r = a >> k
			cf = a>>(k-1)&1 != 0
			if s.Op == x.SHRD {
				if k <= n {
					r |= b << (n - k)
				} else {
					r = b>>(k-n) | a<<(2*n-k)
					cf = b>>(k-n-1)&1 != 0
				}
			}
		case x.SAR:
			v := signed(a, n)
			r = uint64(v >> k)
			cf = v>>(k-1)&1 != 0
		}
		s.szp(r, n)
		of = (a^r)&sign != 0
	}
	s.flag(CF, cf)
	if k == 1 {
		s.flag(OF, of)
	}
	s.write(dst, r)
}

func (s *instruction) bitTest() {
	dst, src := s.Args[0], s.Args[1]
	n := s.width(dst)
	index := s.read(src)
	if a, ok := dst.(x.Mem); ok {
		if _, reg := src.(x.Reg); reg {
			a.Disp += signed(index&^uint64(n-1), n) / 8
		}
		dst = a
	}
	bit := uint64(1) << (index & uint64(n-1))
	v := s.read(dst)
	s.flag(CF, v&bit != 0)
	switch s.Op {
	case x.BTC:
		s.write(dst, v^bit)
	case x.BTS:
		s.write(dst, v|bit)
	case x.BTR:
		s.write(dst, v&^bit)
	}
}

func (s *instruction) count() {
	dst := s.Args[0]
	n := s.width(dst)
	a := s.read(s.Args[1])
	var v int
	switch s.Op {
	case x.POPCNT:
		s.RFLAGS &^= arithmeticFlags
		s.flag(ZF, a == 0)
		v = bits.OnesCount64(a)
	case x.BSF, x.BSR:
		s.flag(ZF, a == 0)
		if a == 0 {
			return
		}
		if s.Op == x.BSF {
			v = bits.TrailingZeros64(a)
		} else {
			v = bits.Len64(a) - 1
		}
	case x.LZCNT, x.TZCNT:
		if s.Op == x.LZCNT {
			v = n - bits.Len64(a)
		} else {
			v = min(n, bits.TrailingZeros64(a))
		}
		s.flag(CF, a == 0)
		s.flag(ZF, v == 0)
	}
	s.write(dst, uint64(v))
}
