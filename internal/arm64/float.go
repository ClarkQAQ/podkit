package arm64

import "math"

func fpValue(v uint64, size int) float64 {
	if size == 4 {
		return float64(math.Float32frombits(uint32(v)))
	}
	return math.Float64frombits(v)
}

func (c *CPU) reciprocalEstimate(x float64, size int, sqrt bool) float64 {
	switch {
	case math.IsNaN(x):
		return x
	case x == 0:
		c.FPSR |= 2
		return math.Copysign(math.Inf(1), x)
	case sqrt && x < 0:
		c.FPSR |= 1
		return math.NaN()
	case math.IsInf(x, 0):
		return math.Copysign(0, x)
	}
	// FRECPE and FRSQRTE sample the midpoint of a mantissa bucket
	// and return an eight-bit estimate for Newton refinement.
	m, e := math.Frexp(math.Abs(x))
	var estimate float64
	if sqrt {
		if e&1 != 0 {
			m *= 0.5
			e++
		}
		scale := 256.0
		if m < 0.5 {
			scale = 512
		}
		estimate = math.Sqrt(scale / (math.Floor(m*scale) + 0.5))
		e /= 2
	} else {
		if size == 4 && e < -127 || e < -1023 {
			c.FPSR |= 4 | 16
			return math.Copysign(math.Inf(1), x)
		}
		estimate = 512 / (math.Floor(m*512) + 0.5)
	}
	return math.Copysign(math.Ldexp(math.Round(estimate*256), -e-8), x)
}

func fpBits(v float64, size int) uint64 {
	if size == 4 {
		return uint64(math.Float32bits(float32(v)))
	}
	return math.Float64bits(v)
}

func fpImm(imm uint32, size int) uint64 {
	exp := int(imm>>4&3) + 1
	if imm&64 != 0 {
		exp -= 4
	}
	x := math.Ldexp(float64(16+imm&15), exp-4)
	if imm&128 != 0 {
		x = -x
	}
	return fpBits(x, size)
}

func (c *CPU) compareFP(a, b float64, signal bool) {
	switch {
	case a == b:
		c.NZCV = zero | carry
	case a < b:
		c.NZCV = negative
	case a > b:
		c.NZCV = carry
	default:
		c.NZCV = carry | overflow
		if signal {
			c.FPSR |= 1
		}
	}
}

func fpRound(x float64, mode uint32) float64 {
	switch mode {
	case 0:
		return math.RoundToEven(x)
	case 1:
		return math.Ceil(x)
	case 2:
		return math.Floor(x)
	case 3:
		return math.Trunc(x)
	default:
		return math.Round(x)
	}
}

func (c *CPU) fpInt(x float64, w uint32, unsigned bool, mode uint32) uint64 {
	if math.IsNaN(x) {
		c.FPSR |= 1
		return 0
	}
	v := fpRound(x, mode)
	maxVal := mask(w)
	if !unsigned {
		maxVal >>= 1
	}
	limit := float64(maxVal) + 1
	if v >= limit {
		c.FPSR |= 1
		return maxVal
	}
	if unsigned && v < 0 {
		c.FPSR |= 1
		return 0
	}
	if !unsigned && v < -limit {
		c.FPSR |= 1
		return maxVal + 1
	}
	if x != v {
		c.FPSR |= 16
	}
	if unsigned {
		return uint64(v)
	}
	return uint64(int64(v)) & mask(w)
}

func intFP(raw uint64, w uint32, unsigned bool) float64 {
	if unsigned {
		return float64(raw & mask(w))
	}
	return float64(int64(sext(raw, w)))
}

func fpMinMax(x, y float64, minimum, numeric bool) float64 {
	if numeric {
		if math.IsNaN(x) {
			return y
		}
		if math.IsNaN(y) {
			return x
		}
	}
	if !numeric && (math.IsNaN(x) || math.IsNaN(y)) {
		return math.NaN()
	}
	if minimum {
		return math.Min(x, y)
	}
	return math.Max(x, y)
}

func (c *CPU) floating(op uint32) error {
	d, n, m := op&31, op>>5&31, op>>16&31
	size := 4 << (op >> 22 & 1)
	nb, mb := get(c.V[n][:size]), get(c.V[m][:size])
	a, b := fpValue(nb, size), fpValue(mb, size)
	var out uint64
	switch {
	case op&0xff000000 == 0x1f000000: // fused multiply-add
		add := fpValue(get(c.V[op>>10&31][:size]), size)
		if op>>21&1 != 0 {
			add = -add
		}
		if (op>>21^op>>15)&1 != 0 {
			a = -a
		}
		out = fpBits(math.FMA(a, b, add), size)
	case op&0x7f000000 != 0x1e000000:
		return ErrIllegal
	case op&(1<<21) == 0 || op>>10&63 == 0: // integer conversions and FMOV
		w := width(op)
		scale := 0
		if op&(1<<21) == 0 {
			scale = 64 - int(op>>10&63)
		}
		switch m & 7 {
		case 0, 1, 4, 5:
			mode := m >> 3
			if m&4 != 0 {
				mode = 4
			}
			c.put(d, c.fpInt(math.Ldexp(a, scale), w, m&1 != 0, mode))
			return nil
		case 2, 3:
			out = fpBits(math.Ldexp(intFP(c.reg(n), w, m&1 != 0), -scale), size)
		case 6:
			if m == 14 && op>>22&3 == 2 {
				nb = le.Uint64(c.V[n][8:])
			}
			c.put(d, nb&mask(w))
			return nil
		case 7:
			if m == 15 && op>>22&3 == 2 {
				le.PutUint64(c.V[d][8:], c.reg(n))
				return nil
			}
			out = c.reg(n)
		}
	case op>>10&3 == 1: // FCCMP
		if c.cond(op >> 12) {
			c.compareFP(a, b, op&16 != 0)
		} else {
			c.NZCV = uint64(op&15) << 28
		}
		return nil
	case op>>10&3 == 3: // FCSEL
		if c.cond(op >> 12) {
			out = nb
		} else {
			out = mb
		}
	case op>>10&3 == 2:
		var v float64
		switch op >> 12 & 15 {
		case 0:
			v = a * b
		case 1:
			if b == 0 && !math.IsNaN(a) && !math.IsInf(a, 0) {
				if a == 0 {
					c.FPSR |= 1
				} else {
					c.FPSR |= 2
				}
			}
			v = a / b
		case 2:
			v = a + b
		case 3:
			v = a - b
		case 4, 5, 6, 7:
			v = fpMinMax(a, b, op>>12&1 != 0, op>>13&1 != 0)
		case 8:
			v = -a * b
		default:
			return ErrIllegal
		}
		out = fpBits(v, size)
	case op>>10&7 == 4: // FMOV immediate
		out = fpImm(op>>13&255, size)
	case op>>10&15 == 8: // FCMP, FCMPE
		if op&8 != 0 {
			b = 0
		}
		c.compareFP(a, b, op&16 != 0)
		return nil
	case op>>10&31 == 16:
		kind := op >> 15 & 63
		sign := uint64(1) << (8*size - 1)
		switch kind {
		case 0:
			out = nb
		case 1:
			out = nb &^ sign
		case 2:
			out = nb ^ sign
		case 3:
			if a < 0 {
				c.FPSR |= 1
			}
			out = fpBits(math.Sqrt(a), size)
		case 4, 5:
			size = 4 << (kind & 1)
			out = fpBits(a, size)
		case 8, 9, 10, 11, 12, 14, 15:
			mode := kind - 8
			if mode >= 6 {
				mode = uint32(c.FPCR >> 22 & 3)
			}
			v := fpRound(a, mode)
			if kind == 14 && v != a && !math.IsNaN(a) {
				c.FPSR |= 16
			}
			out = fpBits(v, size)
		default:
			return ErrIllegal
		}
	default:
		return ErrIllegal
	}
	c.V[d] = [16]byte{}
	set(c.V[d][:size], out)
	return nil
}
