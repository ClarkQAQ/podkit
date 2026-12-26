package x86

import (
	"math"

	x "golang.org/x/arch/x86/x86asm"
)

func readFP(b []byte) float64 {
	if len(b) == 4 {
		return float64(math.Float32frombits(le.Uint32(b)))
	}
	return math.Float64frombits(le.Uint64(b))
}

func writeFP(b []byte, v float64) {
	if len(b) == 4 {
		le.PutUint32(b, math.Float32bits(float32(v)))
	} else {
		le.PutUint64(b, math.Float64bits(v))
	}
}

func round(v float64, mode uint32) float64 {
	switch mode & 3 {
	case 1:
		return math.Floor(v)
	case 2:
		return math.Ceil(v)
	case 3:
		return math.Trunc(v)
	}
	return math.RoundToEven(v)
}

func fpInt(v float64, n int, mode uint32) (uint64, uint32) {
	r := round(v, mode)
	lim := float64(uint64(1) << (n - 1))
	if math.IsNaN(r) || r >= lim || r < -lim {
		return 1 << (n - 1), 1
	}
	if r != v {
		return uint64(int64(r)), 1 << 5
	}
	return uint64(int64(r)), 0
}

func fpFlags(a, b float64) uint64 {
	switch {
	case math.IsNaN(a) || math.IsNaN(b):
		return ZF | PF | CF
	case a == b:
		return ZF
	case a < b:
		return CF
	}
	return 0
}

func fpTest(a, b float64, imm int) bool {
	var v bool
	switch imm & 3 {
	case 0:
		v = a == b
	case 1:
		v = a < b
	case 2:
		v = a <= b
	case 3:
		v = math.IsNaN(a) || math.IsNaN(b)
	}
	return v != (imm&4 != 0)
}

func (s *instruction) float(a, b vec, imm int) {
	dst, src := s.Args[0], s.Args[1]
	mode := s.MXCSR >> 13
	switch s.Op {
	case x.CVTSI2SD, x.CVTSI2SS:
		n := 8
		if s.Op == x.CVTSI2SS {
			n = 4
		}
		v := signed(le.Uint64(b[:]), s.width(src))
		if n == 4 {
			le.PutUint32(a[:], math.Float32bits(float32(v)))
		} else {
			writeFP(a[:8], float64(v))
		}
	case x.CVTSD2SI, x.CVTTSD2SI, x.CVTSS2SI, x.CVTTSS2SI:
		n := 8
		if s.Op == x.CVTSS2SI || s.Op == x.CVTTSS2SI {
			n = 4
		}
		if s.Op == x.CVTTSS2SI || s.Op == x.CVTTSD2SI {
			mode = 3
		}
		v, f := fpInt(readFP(b[:n]), s.width(dst), mode)
		s.MXCSR |= f
		s.write(dst, v)
		return
	case x.CVTSD2SS:
		writeFP(a[:4], readFP(b[:8]))
	case x.CVTSS2SD:
		writeFP(a[:8], readFP(b[:4]))
	case x.CVTPS2PD, x.CVTPD2PS, x.CVTDQ2PS, x.CVTDQ2PD, x.CVTPD2DQ, x.CVTTPD2DQ, x.CVTPS2DQ, x.CVTTPS2DQ:
		a = vec{}
		n, m := 4, 4
		if s.Op == x.CVTPS2PD || s.Op == x.CVTDQ2PD {
			m = 8
		}
		if s.Op == x.CVTPD2PS || s.Op == x.CVTPD2DQ || s.Op == x.CVTTPD2DQ {
			n = 8
		}
		if s.Op == x.CVTTPD2DQ || s.Op == x.CVTTPS2DQ {
			mode = 3
		}
		for j := 0; j < 16/max(n, m); j++ {
			in, out := b[j*n:(j+1)*n], a[j*m:(j+1)*m]
			switch s.Op {
			case x.CVTDQ2PS, x.CVTDQ2PD:
				writeFP(out, float64(int32(le.Uint32(in))))
			case x.CVTPS2PD, x.CVTPD2PS:
				writeFP(out, readFP(in))
			default:
				v, f := fpInt(readFP(in), 32, mode)
				s.MXCSR |= f
				put(out, v)
			}
		}
	case x.UCOMISD, x.COMISD, x.UCOMISS, x.COMISS:
		n := 8
		if s.Op == x.UCOMISS || s.Op == x.COMISS {
			n = 4
		}
		f := fpFlags(readFP(a[:n]), readFP(b[:n]))
		if f&PF != 0 && (s.Op == x.COMISD || s.Op == x.COMISS) {
			s.MXCSR |= 1
		}
		s.RFLAGS = s.RFLAGS&^arithmeticFlags | f
		return
	default:
		n, size := 8, 16
		switch s.Op {
		case x.ADDSS, x.SUBSS, x.MULSS, x.DIVSS, x.MINSS, x.MAXSS, x.SQRTSS, x.CMPSS, x.RCPSS, x.RSQRTSS, x.ROUNDSS:
			n, size = 4, 4
		case x.ADDSD, x.SUBSD, x.MULSD, x.DIVSD, x.MINSD, x.MAXSD, x.SQRTSD, x.CMPSD_XMM, x.ROUNDSD:
			size = 8
		case x.ADDPS, x.SUBPS, x.MULPS, x.DIVPS, x.MINPS, x.MAXPS, x.SQRTPS, x.CMPPS, x.RCPPS, x.RSQRTPS, x.ROUNDPS:
			n = 4
		case x.ADDPD, x.SUBPD, x.MULPD, x.DIVPD, x.MINPD, x.MAXPD, x.SQRTPD, x.CMPPD, x.ROUNDPD:
		default:
			s.err = ErrIllegal
			return
		}
		for j := 0; j < size; j += n {
			out := a[j : j+n]
			l, r := readFP(out), readFP(b[j:j+n])
			var v float64
			switch s.Op {
			case x.ADDSS, x.ADDSD, x.ADDPS, x.ADDPD:
				v = l + r
			case x.SUBSS, x.SUBSD, x.SUBPS, x.SUBPD:
				v = l - r
			case x.MULSS, x.MULSD, x.MULPS, x.MULPD:
				v = l * r
			case x.DIVSS, x.DIVSD, x.DIVPS, x.DIVPD:
				v = l / r
				if r == 0 && l != 0 && !math.IsInf(l, 0) && !math.IsNaN(l) {
					s.MXCSR |= 4
				}
			case x.MINSS, x.MINSD, x.MINPS, x.MINPD:
				if !(l < r) {
					copy(out, b[j:j+n])
				}
				continue
			case x.MAXSS, x.MAXSD, x.MAXPS, x.MAXPD:
				if !(l > r) {
					copy(out, b[j:j+n])
				}
				continue
			case x.SQRTSS, x.SQRTSD, x.SQRTPS, x.SQRTPD:
				v = math.Sqrt(r)
			case x.RCPSS, x.RCPPS:
				v = 1 / r
			case x.RSQRTSS, x.RSQRTPS:
				v = 1 / math.Sqrt(r)
			case x.ROUNDSS, x.ROUNDSD, x.ROUNDPS, x.ROUNDPD:
				if imm&4 == 0 {
					mode = uint32(imm)
				}
				v = round(r, mode)
			case x.CMPSS, x.CMPSD_XMM, x.CMPPS, x.CMPPD:
				clear(out)
				if fpTest(l, r, imm) {
					put(out, ^uint64(0))
				}
				continue
			}
			if math.IsNaN(v) && !math.IsNaN(l) && !math.IsNaN(r) {
				s.MXCSR |= 1
				v = math.Float64frombits(0xfff8000000000000)
			}
			writeFP(out, v)
		}
	}
	s.writeVec(dst, a)
}
