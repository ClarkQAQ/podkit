package arm64

import (
	"math"
	"math/bits"
)

func selectMask(ok bool) uint64 {
	if ok {
		return ^uint64(0)
	}
	return 0
}

func (c *CPU) vectorUnary(op uint32, num, size int) error {
	d, n := op&31, op>>5&31
	kind := op >> 12 & 31
	u := op>>29&1 != 0
	var out [16]byte
	switch kind {
	case 0, 1:
		group := 8
		if u {
			group = 4
		}
		if kind == 1 {
			group = 2
		}
		if size >= group || num < group {
			return ErrIllegal
		}
		for i := 0; i < num; i += size {
			copy(lane(&out, i, size), lane(&c.V[n], i^(group-size), size))
		}
	case 2, 6: // ADDLP, ADALP
		if size >= 8 || num < size*2 {
			return ErrIllegal
		}
		for i := 0; i < num; i += size * 2 {
			src := func(j int) uint64 { return vecInt(get(lane(&c.V[n], j, size)), uint32(size*8), u) }
			sum := src(i) + src(i+size)
			if kind == 6 {
				sum += get(lane(&c.V[d], i, size*2))
			}
			set(lane(&out, i, size*2), sum)
		}
	case 5:
		for i := 0; i < num; i++ {
			v := c.V[n][i]
			switch {
			case !u:
				out[i] = uint8(bits.OnesCount8(v))
			case size == 1:
				out[i] = ^v
			case size == 2:
				out[i] = bits.Reverse8(v)
			default:
				return ErrIllegal
			}
		}
	case 19: // SHLL, SHLL2
		if !u || size > 4 || num < 8 {
			return ErrIllegal
		}
		for i := 0; i < 8; i += size {
			copy(lane(&out, i*2+size, size), lane(&c.V[n], num-8+i, size))
		}
	case 18, 20: // XTN, SQXTUN, SQXTN, UQXTN
		if size == 8 || num < 8 && kind == 18 && !u {
			return ErrIllegal
		}
		offset := 0
		if num == 16 {
			copy(out[:8], c.V[d][:8])
			offset = 8
		}
		unsigned := kind == 20 && u
		for i := 0; i < min(num, 8); i += size {
			x := get(lane(&c.V[n], 2*i, 2*size))
			if kind == 20 || u {
				x = vecInt(x, uint32(16*size), unsigned)
				x = c.saturate(x, uint32(8*size), unsigned, u)
			}
			set(lane(&out, offset+i, size), x)
		}
	case 22, 23: // FCVTN, FCVTN2, FCVTL, FCVTL2
		if u || size != 2 || num < 8 {
			return ErrIllegal
		}
		half := num - 8
		if kind == 22 {
			copy(out[:half], c.V[d][:half])
			for i := 0; i < 8; i += 4 {
				x := fpValue(get(lane(&c.V[n], i*2, 8)), 8)
				set(lane(&out, half+i, 4), fpBits(x, 4))
			}
		} else {
			for i := 0; i < 8; i += 4 {
				x := fpValue(get(lane(&c.V[n], half+i, 4)), 4)
				set(lane(&out, i*2, 8), fpBits(x, 8))
			}
		}
	default:
		if kind == 15 || kind >= 24 {
			size = 4 << (op >> 22 & 1)
			if op>>28&1 != 0 {
				num = size
			}
		}
		w := uint32(size * 8)
		for i := 0; i < num; i += size {
			a := get(lane(&c.V[n], i, size))
			s := int64(sext(a, w))
			var v uint64
			switch kind {
			case 4:
				if !u && s < 0 {
					a = ^a & mask(w)
				}
				v = uint64(bits.LeadingZeros64(a)) - uint64(64-w)
				if !u {
					v--
				}
			case 8:
				v = selectMask(s > 0 || u && s == 0)
			case 9:
				v = selectMask(s == 0 || u && s < 0)
			case 10:
				v = selectMask(s < 0)
			case 11:
				v = a
				if u || s < 0 {
					v = -a
				}
			case 12, 13, 14: // FCMGT, FCMGE, FCMEQ, FCMLE, FCMLT against zero
				if size < 4 || kind == 14 && u || size == 8 && op>>30 == 0 {
					return ErrIllegal
				}
				x := fpValue(a, size)
				if math.IsNaN(x) {
					quiet := uint64(1) << 22
					if size == 8 {
						quiet = 1 << 51
					}
					if kind != 13 || u || a&quiet == 0 {
						c.FPSR |= 1
					}
				}
				switch kind {
				case 12:
					v = selectMask(x > 0 || u && x == 0)
				case 13:
					v = selectMask(x == 0 || u && x < 0)
				case 14:
					v = selectMask(x < 0)
				}
			case 15:
				sign := uint64(1) << (w - 1)
				if u {
					v = a ^ sign
				} else {
					v = a &^ sign
				}
			case 24, 25: // FRINTN/P/M/Z/A/X/I
				mode := (kind-24)<<1 | (op >> 23 & 1)
				exact := u && mode == 2
				if u {
					switch mode {
					case 0:
						mode = 4
					case 1:
						return ErrIllegal
					default:
						mode = uint32(c.FPCR >> 22 & 3)
					}
				}
				x := fpValue(a, size)
				y := fpRound(x, mode)
				if exact && x != y && !math.IsNaN(x) {
					c.FPSR |= 16
				}
				v = fpBits(y, size)
			case 26, 27:
				mode := (kind-26)<<1 | (op >> 23 & 1)
				v = c.fpInt(fpValue(a, size), w, u, mode)
			case 28:
				v = c.fpInt(fpValue(a, size), w, u, 4)
			case 29:
				if op>>23&1 != 0 {
					v = fpBits(c.reciprocalEstimate(fpValue(a, size), size, u), size)
				} else {
					v = fpBits(intFP(a, w, u), size)
				}
			case 31:
				if !u {
					return ErrIllegal
				}
				v = fpBits(math.Sqrt(fpValue(a, size)), size)
			default:
				return ErrIllegal
			}
			set(lane(&out, i, size), v)
		}
	}
	c.V[d] = out
	return nil
}

func (c *CPU) vectorBinary(op uint32, num, size int) error {
	d, n, m := op&31, op>>5&31, op>>16&31
	kind := op >> 11 & 31
	u := op>>29&1 != 0
	special := op&(1<<23) != 0
	if kind >= 24 {
		size = 4 << (op >> 22 & 1)
		if op>>28&1 != 0 {
			num = size
		}
	}
	var out [16]byte
	w := uint32(size * 8)
	for i := 0; i < num; i += size {
		a, b := get(lane(&c.V[n], i, size)), get(lane(&c.V[m], i, size))
		prev := get(lane(&c.V[d], i, size))
		if kind == 20 || kind == 21 || kind == 23 || u && (kind == 24 || kind == 30 || kind == 26 && !special) {
			if num < 2*size {
				return ErrIllegal
			}
			idx := i * 2
			src := n
			if idx >= num {
				idx -= num
				src = m
			}
			a, b = get(lane(&c.V[src], idx, size)), get(lane(&c.V[src], idx+size, size))
		}
		sa, sb := int64(sext(a, w)), int64(sext(b, w))
		if u && size < 8 {
			sa, sb = int64(a), int64(b)
		}
		var v uint64
		switch kind {
		case 0, 2, 4:
			if size == 8 {
				return ErrIllegal
			}
			if kind == 4 {
				sb = -sb
			}
			if kind == 2 {
				sa++
			}
			v = uint64((sa + sb) >> 1)
		case 1, 5:
			if u {
				v = a + b
				if kind == 5 {
					v = a - b
					if b > a {
						v = 0
						c.FPSR |= 1 << 27
					}
				} else if v < a || v > mask(w) {
					v = mask(w)
					c.FPSR |= 1 << 27
				}
			} else {
				v = a + b
				if kind == 5 {
					v = a - b
					sb = -sb
				}
				if (sa < 0) == (sb < 0) && (sa < 0) != (int64(sext(v, w)) < 0) {
					v = mask(w - 1)
					if sa < 0 {
						v++
					}
					c.FPSR |= 1 << 27
				}
			}
		case 3:
			switch op>>22&3 | op>>27&4 {
			case 0:
				v = a & b
			case 1:
				v = a &^ b
			case 2:
				v = a | b
			case 3:
				v = a | ^b
			case 4:
				v = a ^ b
			case 5:
				v = prev&a | b&^prev
			case 6:
				v = b&a | prev&^b
			case 7:
				v = prev&b | a&^b
			}
		case 6, 7:
			gt := sa > sb
			if u {
				gt = a > b
			}
			v = selectMask(gt || kind == 7 && a == b)
		case 8, 10:
			s := int(int8(b))
			if s >= 0 {
				v = a << s
			} else {
				if u {
					v = a >> (-s)
				} else {
					v = uint64(sa >> (-s))
				}
				if kind == 10 && -s <= size*8 {
					v += a >> (-s - 1) & 1
				}
			}
		case 12, 20:
			v = uint64(max(sa, sb))
		case 13, 21:
			v = uint64(min(sa, sb))
		case 14, 15:
			v = uint64(max(sa, sb) - min(sa, sb))
			if kind == 15 {
				v += prev
			}
		case 16:
			if u {
				v = a - b
			} else {
				v = a + b
			}
		case 17:
			if u {
				v = selectMask(a == b)
			} else {
				v = selectMask(a&b != 0)
			}
		case 18:
			if u {
				v = prev - a*b
			} else {
				v = prev + a*b
			}
		case 19:
			if u {
				return ErrIllegal
			}
			v = a * b
		case 22: // SQDMULH, SQRDMULH
			if size != 2 && size != 4 {
				return ErrIllegal
			}
			v = c.doubleMulHigh(a, b, w, u)
		case 23:
			v = a + b
		default:
			x, y := fpValue(a, size), fpValue(b, size)
			var f float64
			switch kind {
			case 24, 30:
				f = fpMinMax(x, y, special, kind == 24)
			case 25:
				if special {
					x = -x
				}
				f = math.FMA(x, y, fpValue(prev, size))
			case 26:
				if special && u {
					f = math.Abs(x - y)
				} else if special {
					f = x - y
				} else {
					f = x + y
				}
			case 27:
				f = x * y
			case 28:
				if u {
					v = selectMask(x > y || !special && x == y)
				} else {
					v = selectMask(x == y)
				}
			case 31:
				switch {
				case u:
					f = x / y
				case x == 0 && math.IsInf(y, 0) || y == 0 && math.IsInf(x, 0):
					f = 2
					if special {
						f = 1.5
					}
				case special: // FRSQRTS
					f = math.FMA(-x, y, 3) * 0.5
				default: // FRECPS
					f = math.FMA(-x, y, 2)
				}
			default:
				return ErrIllegal
			}
			if kind != 28 {
				v = fpBits(f, size)
			}
		}
		set(lane(&out, i, size), v)
	}
	c.V[d] = out
	return nil
}
