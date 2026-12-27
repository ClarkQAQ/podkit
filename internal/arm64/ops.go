package arm64

import "math"

// Different-width vector operations read one half of each narrow operand.
func (c *CPU) wide(op uint32, num, size int) error {
	if size == 8 || op>>28&1 != 0 {
		return ErrIllegal
	}
	d, n, m := op&31, op>>5&31, op>>16&31
	kind := op >> 12 & 15
	u := op>>29&1 != 0
	var out [16]byte
	half := num - 8
	w := uint32(size * 8)
	if kind == 4 || kind == 6 { // ADDHN, SUBHN and rounding variants
		if half != 0 {
			copy(out[:8], c.V[d][:8])
		}
		for i := 0; i < 8; i += size {
			a := get(lane(&c.V[n], i*2, size*2))
			b := get(lane(&c.V[m], i*2, size*2))
			if kind == 6 {
				b = -b
			}
			if u {
				a += uint64(1) << (w - 1)
			}
			set(lane(&out, half+i, size), (a+b)>>w)
		}
		c.V[d] = out
		return nil
	}
	for i := 0; i < 8; i += size {
		a := vecInt(get(lane(&c.V[n], half+i, size)), w, u)
		b := vecInt(get(lane(&c.V[m], half+i, size)), w, u)
		acc := get(lane(&c.V[d], 2*i, 2*size))
		var value uint64
		switch kind {
		case 0, 1, 2, 3:
			if kind&1 != 0 {
				a = get(lane(&c.V[n], 2*i, 2*size))
			}
			if kind&2 != 0 {
				b = -b
			}
			value = a + b
		case 5, 7:
			value = uint64(max(int64(a), int64(b)) - min(int64(a), int64(b)))
			if kind == 5 {
				value += acc
			}
		case 8:
			value = acc + a*b
		case 10:
			value = acc - a*b
		case 12:
			value = a * b
		default:
			return ErrIllegal
		}
		set(lane(&out, 2*i, 2*size), value)
	}
	c.V[d] = out
	return nil
}

func (c *CPU) doubleMulHigh(a, b uint64, w uint32, round bool) uint64 {
	product := int64(sext(a, w)) * int64(sext(b, w))
	if round {
		product += 1 << (w - 2)
	}
	return c.saturate(uint64(product>>(w-1)), w, false, false)
}

// Multiply by a single element of a SIMD register.
func (c *CPU) element(op uint32) error {
	d, n, m := op&31, op>>5&31, op>>16&31
	size := 1 << (op >> 22 & 3)
	num := 8 << (op >> 30 & 1)
	idx := int(op>>11&1)*8 + int(op>>21&1)*4
	if size == 2 {
		idx += int(m>>4) * 2
		m &= 15
	}
	if size == 1 || idx%size != 0 {
		return ErrIllegal
	}
	kind := op >> 12 & 15
	if kind > 13 || kind&3 == 3 {
		return ErrIllegal
	}
	u := op>>29&1 != 0
	if kind >= 12 && (u || size == 8) {
		return ErrIllegal
	}
	half, dstSize := 0, size
	if kind&3 == 2 {
		if size == 8 {
			return ErrIllegal
		}
		half, num, dstSize = num-8, 8, 2*size
	} else if op>>28&1 != 0 {
		num = size
	}
	var out [16]byte
	b := get(lane(&c.V[m], idx, size))
	for i := 0; i < num/size; i++ {
		a := get(lane(&c.V[n], half+i*size, size))
		acc := get(lane(&c.V[d], i*dstSize, dstSize))
		var value uint64
		if kind >= 12 { // SQDMULH, SQRDMULH
			value = c.doubleMulHigh(a, b, uint32(size*8), kind == 13)
		} else if kind&3 == 1 {
			if size == 2 {
				return ErrIllegal
			}
			x, y := fpValue(a, size), fpValue(b, size)
			switch kind {
			case 1:
				value = fpBits(math.FMA(x, y, fpValue(acc, size)), size)
			case 5:
				value = fpBits(math.FMA(-x, y, fpValue(acc, size)), size)
			case 9:
				value = fpBits(x*y, size)
			}
		} else {
			w := uint32(size * 8)
			value = vecInt(a, w, u) * vecInt(b, w, u)
			switch kind >> 2 {
			case 0:
				value = acc + value
			case 1:
				value = acc - value
			}
		}
		set(lane(&out, i*dstSize, dstSize), value)
	}
	c.V[d] = out
	return nil
}
