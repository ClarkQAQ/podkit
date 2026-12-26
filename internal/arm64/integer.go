package arm64

import (
	"encoding/binary"
	"hash/crc32"
	"math/bits"
)

func (c *CPU) setNZ(x uint64, w uint32) {
	c.NZCV = (x >> (w - 32)) & negative
	if x == 0 {
		c.NZCV = zero
	}
}

// For subtraction, cin is the architectural carry (one means no borrow).
func (c *CPU) add(op uint32, a, b, cin uint64) uint64 {
	if op&(1<<30) != 0 {
		b = ^b
	}
	w := width(op)
	a, b = a&mask(w), b&mask(w)
	x, co := bits.Add64(a, b, cin)
	if w == 32 {
		co, x = x>>32, uint64(uint32(x))
	}
	if op&(1<<29) != 0 {
		c.setNZ(x, w)
		c.NZCV |= co<<29 | ((a^x)&(b^x)>>(w-1))<<28
	}
	return x
}

func (c *CPU) logical(op uint32, b uint64, sp bool) {
	a, rd, w := c.reg(op>>5&31), op&31, width(op)
	switch op >> 29 & 3 {
	case 0, 3:
		a &= b
	case 1:
		a |= b
	case 2:
		a ^= b
	}
	a &= mask(w)
	if op>>29&3 == 3 {
		c.setNZ(a, w)
		sp = false
	}
	if rd != 31 || sp {
		c.X[rd] = a
	}
}

func (c *CPU) addSP(op uint32, x uint64) {
	r := c.add(op, c.X[op>>5&31], x, uint64(op>>30&1))
	if d := op & 31; d != 31 || op&(1<<29) == 0 {
		c.X[d] = r
	}
}

func (c *CPU) immediate(op uint32) error {
	d, n, w := op&31, op>>5&31, width(op)
	r, s, kind := op>>16&63, op>>10&63, op>>29&3
	var value uint64
	switch op >> 23 & 7 {
	case 0, 1: // ADR, ADRP
		delta := sext(uint64(op>>5&0x7ffff)<<2|uint64(kind), 21)
		if w == 64 {
			value = c.PC&^4095 + delta<<12
		} else {
			value = c.PC + delta
			w = 64
		}
	case 2: // ADD/SUB immediate
		c.addSP(op, uint64(op>>10&4095)<<(12*(op>>22&1)))
		return nil
	case 4: // Logical immediate: replicate a rotated run of ones.
		size := uint32(1) << bits.Len32((op>>22&1)<<6|(^s&63)) >> 1
		if size < 2 || size > w || s&(size-1) == size-1 {
			return ErrIllegal
		}
		r &= size - 1
		elem := mask((s & (size - 1)) + 1)
		elem = (elem>>r | elem<<(size-r)) & mask(size)
		for size < w {
			elem |= elem << size
			size *= 2
		}
		c.logical(op, elem, true)
		return nil
	case 5: // MOVN, MOVZ, MOVK
		shift := (op >> 21 & 3) * 16
		if shift >= w || kind == 1 {
			return ErrIllegal
		}
		value = uint64(op>>5&65535) << shift
		if kind == 0 {
			value = ^value
		} else if kind == 3 {
			value |= c.reg(d) &^ (uint64(65535) << shift)
		}
	case 6: // SBFM, BFM, UBFM
		if kind == 3 || op>>22&1 != op>>31 || r >= w || s >= w {
			return ErrIllegal
		}
		src := c.reg(n)
		count, dst := s+1, uint32(0)
		if s >= r {
			count -= r
			src >>= r
		} else {
			dst = w - r
		}
		value = (src & mask(count)) << dst
		if kind == 0 {
			value = sext(value, count+dst)
		} else if kind == 1 {
			value |= c.reg(d) &^ (mask(count) << dst)
		}
	case 7: // EXTR
		if kind != 0 || op>>22&1 != op>>31 || op&(1<<21) != 0 || s >= w {
			return ErrIllegal
		}
		value = c.reg(n)<<(w-s) | (c.reg(r&31)&mask(w))>>s
	default:
		return ErrIllegal
	}
	c.put(d, value&mask(w))
	return nil
}

func shift(v uint64, kind, s, w uint32) uint64 {
	switch kind & 3 {
	case 0:
		return v << s
	case 1:
		return v & mask(w) >> s
	case 2:
		return uint64(int64(sext(v, w)) >> s)
	default:
		v &= mask(w)
		return v>>s | v<<(w-s)
	}
}

func extend(v uint64, opt uint32) uint64 {
	w := uint32(8) << (opt & 3)
	if opt&4 != 0 {
		return sext(v, w)
	}
	return v & mask(w)
}

func (c *CPU) register(op uint32) error {
	d, n, m, w := op&31, op>>5&31, op>>16&31, width(op)
	a, b := c.reg(n), c.reg(m)
	s := op >> 10 & 63
	var value uint64
	switch op >> 24 & 31 {
	case 10: // Logical shifted register
		if s >= w {
			return ErrIllegal
		}
		b = shift(b, op>>22, s, w)
		if op&(1<<21) != 0 {
			b = ^b
		}
		c.logical(op, b, false)
		return nil
	case 11: // ADD/SUB
		if op&(1<<21) != 0 {
			if s&7 > 4 || op>>22&3 != 0 {
				return ErrIllegal
			}
			c.addSP(op, extend(b, s>>3)<<(s&7))
			return nil
		}
		if s >= w || op>>22&3 == 3 {
			return ErrIllegal
		}
		value = c.add(op, a, shift(b, op>>22, s, w), uint64(op>>30&1))
	case 26:
		switch {
		case op&0x1fe0fc00 == 0x1a000000: // ADC/SBC
			value = c.add(op, a, b, c.NZCV>>29&1)
		case op&0x3fe00410 == 0x3a400000: // CCMN/CCMP
			if !c.cond(op >> 12) {
				c.NZCV = uint64(op&15) << 28
			} else {
				if op&(1<<11) != 0 {
					b = uint64(m)
				}
				c.add(op, a, b, uint64(op>>30&1))
			}
			return nil
		case op&0x3fe00800 == 0x1a800000: // CSEL and variants
			value = a
			if !c.cond(op >> 12) {
				if op&(1<<30) != 0 {
					b = ^b
				}
				value = b + uint64(s&1)
			}
		case op&0x7fff0000 == 0x5ac00000:
			switch s {
			case 0:
				value = bits.Reverse64(a) >> (64 - w)
			case 1:
				value = (a&0xff00ff00ff00ff00)>>8 | (a&0x00ff00ff00ff00ff)<<8
			case 2:
				value = bits.RotateLeft64(bits.ReverseBytes64(a), 32)
			case 3:
				if w != 64 {
					return ErrIllegal
				}
				value = bits.ReverseBytes64(a)
			case 4:
				value = uint64(bits.LeadingZeros64(a&mask(w))) - uint64(64-w)
			case 5:
				if a>>(w-1)&1 != 0 {
					a = ^a
				}
				value = uint64(bits.LeadingZeros64(a&mask(w))) - uint64(65-w)
			default:
				return ErrIllegal
			}
		case op&0x7fe00000 == 0x1ac00000:
			a &= mask(w)
			b &= mask(w)
			switch s {
			case 2:
				if b != 0 {
					value = a / b
				}
			case 3:
				if b != 0 {
					value = uint64(int64(sext(a, w)) / int64(sext(b, w)))
				}
			case 8, 9, 10, 11:
				value = shift(a, s, uint32(b)&(w-1), w)
			case 16, 17, 18, 19, 20, 21, 22, 23:
				table := crc32.IEEETable
				if s&4 != 0 {
					table = crc32.MakeTable(crc32.Castagnoli)
				}
				binary.LittleEndian.PutUint64(c.scratch[:], b)
				value = uint64(^crc32.Update(^uint32(a), table, c.scratch[:1<<(s&3)]))
			default:
				return ErrIllegal
			}
		default:
			return ErrIllegal
		}
	case 27:
		if op>>29&3 != 0 {
			return ErrIllegal
		}
		switch op >> 21 & 7 {
		case 0:
			value = a * b
		case 1, 5:
			if w != 64 {
				return ErrIllegal
			}
			if op&(1<<23) == 0 {
				value = uint64(int64(int32(a)) * int64(int32(b)))
			} else {
				value = uint64(uint32(a)) * uint64(uint32(b))
			}
		case 2, 6:
			if w != 64 || op>>10&63 != 31 {
				return ErrIllegal
			}
			value, _ = bits.Mul64(a, b)
			if op&(1<<23) == 0 {
				if int64(a) < 0 {
					value -= b
				}
				if int64(b) < 0 {
					value -= a
				}
			}
			c.put(d, value)
			return nil
		default:
			return ErrIllegal
		}
		if op&(1<<15) != 0 {
			value = -value
		}
		value += c.reg(s & 31)
	default:
		return ErrIllegal
	}
	c.put(d, value&mask(w))
	return nil
}
