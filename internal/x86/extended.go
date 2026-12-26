package x86

import (
	"math"
	"math/big"
	"math/bits"

	x "golang.org/x/arch/x86/x86asm"
)

// x87 retains the explicit integer bit in its 80-bit register image. Arithmetic
// rounds to the precision selected in FCW, including the 64-bit significand.
type extended = [10]byte

func packExt(v *big.Float) (r extended) {
	var e uint16
	var m uint64
	if v.Signbit() {
		e = 0x8000
	}
	if v.IsInf() {
		e |= 0x7fff
		m = 1 << 63
	} else if v.Sign() != 0 {
		var f big.Float
		f.SetPrec(64)
		exp := v.MantExp(&f) + 16382
		f.Abs(&f)
		if exp >= 0x7fff {
			e |= 0x7fff
			m = 1 << 63
		} else {
			shift := 64
			if exp <= 0 {
				shift += exp - 1
			} else {
				e |= uint16(exp)
			}
			f.SetMantExp(&f, shift)
			m, _ = f.Uint64()
		}
	}
	le.PutUint64(r[:], m)
	le.PutUint16(r[8:], e)
	return
}

func extInteger(v int64) (r extended) {
	if v == 0 {
		return
	}
	sign := uint16(0)
	if v < 0 {
		sign = 0x8000
		v = -v
	}
	shift := bits.LeadingZeros64(uint64(v))
	le.PutUint64(r[:], uint64(v)<<shift)
	le.PutUint16(r[8:], sign|uint16(16383+63-shift))
	return
}

func extFloat(v float64) extended {
	if math.IsNaN(v) {
		var r extended
		b := math.Float64bits(v)
		le.PutUint64(r[:], 1<<63|b<<11)
		le.PutUint16(r[8:], 0x7fff|uint16(b>>48)&0x8000)
		return r
	}
	b := math.Float64bits(v)
	m, e := b&((1<<52)-1), int(b>>52&2047)
	switch e {
	case 0:
		if m != 0 {
			shift := bits.LeadingZeros64(m)
			m <<= shift
			e = 16383 - 1022 + 11 - shift
		}
	case 2047:
		m, e = 1<<63, 0x7fff
	default:
		m, e = m<<11|1<<63, e+16383-1023
	}
	var r extended
	le.PutUint64(r[:], m)
	le.PutUint16(r[8:], uint16(e)|uint16(b>>48)&0x8000)
	return r
}

func extBig(v extended) *big.Float {
	m, e := le.Uint64(v[:]), le.Uint16(v[8:])&0x7fff
	neg := v[9]&128 != 0
	a := new(big.Float).SetPrec(64)
	if e == 0x7fff {
		if m != 1<<63 {
			return nil
		}
		return a.SetInf(neg)
	}
	a.SetUint64(m)
	if neg {
		a.Neg(a)
	}
	return a.SetMantExp(a, int(max(e, 1))-16383-63)
}

func extDouble(v extended) float64 {
	m, exp := le.Uint64(v[:]), le.Uint16(v[8:])
	e := int(exp&0x7fff) - 16383 + 1023
	if e > 0 && e < 2047 && m>>63 != 0 {
		// Round the low 11 significand bits to nearest, ties to even.
		x := uint64(exp&0x8000)<<48 | uint64(e)<<52 | m<<1>>12
		if m&2047 > 1024 || m&4095 == 3072 {
			x++
		}
		return math.Float64frombits(x)
	}
	b := extBig(v)
	if b == nil {
		return math.NaN()
	}
	f, _ := b.Float64()
	return f
}

func extMath(op x.Op, left, right extended, cw uint16) extended {
	if cw&0xf00 == 0x300 && (op == x.FADD || op == x.FADDP || op == x.FSUB || op == x.FSUBP) {
		if v, ok := exactExtendedSum(left, right, op == x.FSUB || op == x.FSUBP); ok {
			return v
		}
	}
	if (op == x.FMUL || op == x.FMULP || op == x.FIMUL) && cw&0xf00 == 0x300 {
		if r, ok := multiplyExtended(left, right); ok {
			return r
		}
	}
	a, b := extBig(left), extBig(right)
	if a == nil || b == nil {
		return extFloat(math.NaN())
	}
	prec := [4]uint{24, 64, 53, 64}[cw>>8&3]
	mode := [4]big.RoundingMode{big.ToNearestEven, big.ToNegativeInf, big.ToPositiveInf, big.ToZero}[cw>>10&3]
	z := new(big.Float).SetPrec(prec).SetMode(mode)
	switch op {
	case x.FSUBR, x.FSUBRP, x.FISUBR, x.FDIVR, x.FDIVRP, x.FIDIVR:
		a, b = b, a
	}
	switch op {
	case x.FADD, x.FADDP, x.FIADD:
		if a.IsInf() && b.IsInf() && a.Sign() != b.Sign() {
			return extFloat(math.NaN())
		}
		z.Add(a, b)
	case x.FSUB, x.FSUBP, x.FSUBR, x.FSUBRP, x.FISUB, x.FISUBR:
		if a.IsInf() && b.IsInf() && a.Sign() == b.Sign() {
			return extFloat(math.NaN())
		}
		z.Sub(a, b)
	case x.FMUL, x.FMULP, x.FIMUL:
		if a.IsInf() && b.Sign() == 0 || b.IsInf() && a.Sign() == 0 {
			return extFloat(math.NaN())
		}
		z.Mul(a, b)
	default:
		if a.Sign() == 0 && b.Sign() == 0 || a.IsInf() && b.IsInf() {
			return extFloat(math.NaN())
		}
		z.Quo(a, b)
	}
	return packExt(z)
}

func extRound(v extended, mode uint16) extended {
	a := extBig(v)
	if a == nil || a.IsInf() || a.Sign() == 0 || a.MantExp(nil) > 64 {
		return v
	}
	z, _ := a.Int(nil)
	if !a.IsInt() {
		up := false
		switch mode & 3 {
		case 0:
			f := new(big.Float).SetPrec(65)
			f.Sub(a, f.SetInt(z))
			cmp := f.Abs(f).Cmp(big.NewFloat(0.5))
			up = cmp > 0 || cmp == 0 && z.Bit(0) != 0
		case 1:
			up = a.Sign() < 0
		case 2:
			up = a.Sign() > 0
		}
		if up {
			z.Add(z, big.NewInt(int64(a.Sign())))
		}
	}
	if z.Sign() == 0 && a.Sign() < 0 {
		return extFloat(math.Copysign(0, -1))
	}
	return packExt(a.SetInt(z))
}

// multiplyExtended keeps the complete 128-bit product until rounding.
// Denormals, special values and exponent overflow use the generic path.
func multiplyExtended(a, b extended) (r extended, ok bool) {
	ea, eb := le.Uint16(a[8:]), le.Uint16(b[8:])
	sign := (ea ^ eb) & 0x8000
	ea, eb = ea&0x7fff, eb&0x7fff
	if ea == 0x7fff || eb == 0x7fff {
		return r, false
	}
	ma, mb := le.Uint64(a[:]), le.Uint64(b[:])
	if ea == 0 && ma == 0 || eb == 0 && mb == 0 {
		le.PutUint16(r[8:], sign)
		return r, true
	}
	if (ma&mb)>>63 == 0 || ea == 0 || eb == 0 {
		return r, false
	}
	exp := int(ea) + int(eb) - 16383 + 1
	hi, lo := bits.Mul64(ma, mb)
	if hi>>63 == 0 {
		hi = hi<<1 | lo>>63
		lo <<= 1
		exp--
	}
	if lo > 1<<63 || lo == 1<<63 && hi&1 != 0 {
		hi++
		if hi == 0 {
			hi = 1 << 63
			exp++
		}
	}
	if exp <= 0 || exp >= 0x7fff {
		return r, false
	}
	le.PutUint64(r[:], hi)
	le.PutUint16(r[8:], sign|uint16(exp))
	return r, true
}

// Split the explicit significand at the binary point. Avoid converting
// through float64, which would lose the low bits of large signed integers.
func extSigned(v extended, width int, mode uint16) (uint64, bool) {
	m, e := le.Uint64(v[:]), le.Uint16(v[8:])
	limit := uint64(1) << (width - 1)
	neg := e&0x8000 != 0
	exp := int(e & 0x7fff)
	if exp == 0x7fff {
		return limit, false
	}
	if m == 0 {
		return 0, true
	}
	shift := 16383 + 63 - max(1, exp)
	var mag uint64
	if shift <= 0 {
		if -shift > bits.LeadingZeros64(m) {
			return limit, false
		}
		mag = m << (-shift)
	} else {
		mag = m >> shift
		frac := m - (mag << shift)
		if frac != 0 {
			switch mode & 3 {
			case 0:
				half := uint64(1) << (shift - 1)
				if shift <= 64 && (frac > half || frac == half && mag&1 != 0) {
					mag++
				}
			case 1:
				if neg {
					mag++
				}
			case 2:
				if !neg {
					mag++
				}
			}
		}
	}
	if mag > limit || mag == limit && !neg {
		return limit, false
	}
	if neg {
		return -mag, true
	}
	return mag, true
}

// Exact cancellation and doubling are common in x87 range reduction.
// Only take the shortcut when the discarded part is identically zero.
func exactExtendedSum(a, b extended, subtract bool) (r extended, ok bool) {
	ma, mb := le.Uint64(a[:]), le.Uint64(b[:])
	ea, eb := le.Uint16(a[8:]), le.Uint16(b[8:])
	if (ma&mb)>>63 == 0 || ea&0x7fff == 0x7fff || eb&0x7fff == 0x7fff || ea&0x7fff == 0 || eb&0x7fff == 0 {
		return r, false
	}
	if subtract {
		eb ^= 0x8000
	}
	if ea&0x7fff < eb&0x7fff || ea&0x7fff == eb&0x7fff && ma < mb {
		ea, eb = eb, ea
		ma, mb = mb, ma
	}
	shift := (ea & 0x7fff) - (eb & 0x7fff)
	if mb>>shift<<shift != mb {
		return r, false
	}
	mb >>= shift
	if (ea^eb)&0x8000 != 0 {
		ma -= mb
		if ma == 0 {
			return r, true
		}
		leading := uint16(bits.LeadingZeros64(ma))
		if leading >= ea&0x7fff {
			return r, false
		}
		ea -= leading
		ma <<= leading
	} else {
		sum, carry := bits.Add64(ma, mb, 0)
		ma = sum
		if carry != 0 {
			if sum&1 != 0 || ea&0x7fff == 0x7ffe {
				return r, false
			}
			ma = sum>>1 | 1<<63
			ea++
		}
	}
	le.PutUint64(r[:], ma)
	le.PutUint16(r[8:], ea)
	return r, true
}
