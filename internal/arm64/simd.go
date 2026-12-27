package arm64

import (
	"math"
	"math/bits"
)

func lane(v *[16]byte, offset, size int) []byte { return v[offset : offset+size] }
func fill(v *[16]byte, num, size int, val uint64) {
	for i := 0; i < num; i += size {
		set(lane(v, i, size), val)
	}
}

func (c *CPU) simd(op uint32) error {
	if op&0x5e000000 == 0x1e000000 {
		return c.floating(op)
	}
	if op>>31 != 0 {
		return ErrIllegal
	}
	d, n, m := op&31, op>>5&31, op>>16&31
	num := 8 << (op >> 30 & 1)
	size := 1 << (op >> 22 & 3)
	u := op&(1<<29) != 0
	scalar := op&(1<<28) != 0
	var out [16]byte
	switch {
	case op&(1<<24) != 0:
		if op&(1<<10) == 0 {
			return c.element(op)
		}
		if op>>19&15 == 0 {
			return c.modified(op, num)
		}
		return c.vectorShift(op, num)
	case op&(1<<21) == 0:
		if op&(1<<10) != 0 {
			return c.vectorCopy(op, num)
		}
		if u { // EXT
			start := int(op >> 11 & 15)
			if start >= num {
				return ErrIllegal
			}
			copy(out[:num], c.V[n][start:num])
			copy(out[num-start:num], c.V[m][:start])
		} else if op&(1<<11) == 0 { // TBL, TBX
			length := int(op>>13&3) + 1
			for i := 0; i < num; i++ {
				index := int(c.V[m][i])
				if index < length*16 {
					out[i] = c.V[(int(n)+index/16)&31][index%16]
				} else if op&(1<<12) != 0 {
					out[i] = c.V[d][i]
				}
			}
		} else { // UZP, TRN, ZIP
			if size >= num {
				return ErrIllegal
			}
			half := int(op >> 14 & 1)
			for i := 0; i < num/2; i += size {
				switch op >> 12 & 3 {
				case 1:
					copy(lane(&out, i, size), lane(&c.V[n], 2*i+half*size, size))
					copy(lane(&out, i+num/2, size), lane(&c.V[m], 2*i+half*size, size))
				case 2, 3:
					src := 2*i + half*size
					if op>>12&3 == 3 {
						src = i + half*num/2
					}
					copy(lane(&out, 2*i, size), lane(&c.V[n], src, size))
					copy(lane(&out, 2*i+size, size), lane(&c.V[m], src, size))
				default:
					return ErrIllegal
				}
			}
		}
	case op&(1<<10) != 0:
		if scalar {
			num = size
		}
		return c.vectorBinary(op, num, size)
	case op&(1<<11) != 0:
		if op>>17&15 == 8 {
			return c.reduce(op, num, size)
		}
		if scalar {
			num = size
		}
		return c.vectorUnary(op, num, size)
	default:
		return c.wide(op, num, size)
	}
	c.V[d] = out
	return nil
}

func (c *CPU) vectorCopy(op uint32, num int) error {
	d, n := op&31, op>>5&31
	imm, kind := int(op>>16&31), int(op>>11&15)
	if imm&15 == 0 {
		return ErrIllegal
	}
	size := imm & -imm
	offset := imm >> 1 &^ (size - 1)
	var out [16]byte
	if op&(1<<29) != 0 {
		copy(lane(&c.V[d], offset, size), lane(&c.V[n], kind&^(size-1), size))
		return nil
	}
	value := get(lane(&c.V[n], offset, size))
	switch kind {
	case 0, 1: // DUP
		if kind == 1 {
			value = c.reg(n)
		}
		if op&(1<<28) != 0 {
			num = size
		}
		fill(&out, num, size, value)
	case 3: // INS
		set(lane(&c.V[d], offset, size), c.reg(n))
		return nil
	case 5, 7: // SMOV, UMOV
		if kind == 5 {
			value = sext(value, uint32(8*size))
		}
		if num == 8 {
			value = uint64(uint32(value))
		}
		c.put(d, value)
		return nil
	default:
		return ErrIllegal
	}
	c.V[d] = out
	return nil
}

func (c *CPU) modified(op uint32, num int) error {
	mode, d := op>>12&15, op&31
	u := op&(1<<29) != 0
	imm := (op>>16&7)<<5 | op>>5&31
	value := uint64(imm)
	size := 4
	switch {
	case mode < 8:
		value <<= 8 * (mode / 2)
	case mode < 12:
		size = 2
		value <<= 8 * ((mode - 8) / 2)
	case mode < 14:
		shift := 8 * (mode - 11)
		value = value<<shift | mask(shift)
	case mode == 14 && !u:
		size = 1
	case mode == 14:
		size, value = 8, 0
		for i := 0; i < 8; i++ {
			if imm>>i&1 != 0 {
				value |= uint64(0xff) << (8 * i)
			}
		}
	case mode == 15:
		if u {
			size = 8
		}
		value = fpImm(imm, size)
	}
	var out [16]byte
	if mode < 14 && u {
		value = ^value
	}
	fill(&out, num, size, value)
	if mode < 12 && mode&1 != 0 {
		for i := 0; i < num; i++ {
			if u {
				out[i] &= c.V[d][i]
			} else {
				out[i] |= c.V[d][i]
			}
		}
	}
	c.V[d] = out
	return nil
}

func vecInt(x uint64, w uint32, u bool) uint64 {
	if u {
		return x
	}
	return sext(x, w)
}

func (c *CPU) saturate(x uint64, w uint32, unsignedIn, unsignedOut bool) uint64 {
	lo, hi := int64(0), int64(mask(w))
	if !unsignedOut {
		hi >>= 1
		lo = ^hi
	}
	var result uint64
	if unsignedIn {
		result = min(x, uint64(hi))
	} else {
		result = uint64(min(max(int64(x), lo), hi))
	}
	if result != x {
		c.FPSR |= 1 << 27 // QC
	}
	return result
}

func (c *CPU) vectorShift(op uint32, num int) error {
	d, n := op&31, op>>5&31
	imm := int(op >> 16 & 127)
	size := 1 << (bits.Len(uint(imm)) - 4)
	left, right := imm-size*8, size*16-imm
	u := op&(1<<29) != 0
	kind := op >> 11 & 31
	var out [16]byte
	start, dest, srcSize, dstSize := 0, 0, size, size
	if op&(1<<28) != 0 {
		num = size
	}
	switch kind {
	case 20: // SSHLL, USHLL
		if size > 4 || num < 8 {
			return ErrIllegal
		}
		start, num, dstSize = num-8, 8, size*2
	case 16, 17, 18, 19: // narrowing
		if size > 4 || num < 8 && kind < 18 && !u {
			return ErrIllegal
		}
		if num == 16 {
			copy(out[:8], c.V[d][:8])
			dest = 8
		}
		num, srcSize = min(num, 8), size*2
	}
	for i := 0; i < num/size; i++ {
		x := get(lane(&c.V[n], start+i*srcSize, srcSize))
		prev := get(lane(&c.V[d], dest+i*dstSize, dstSize))
		w := uint32(srcSize * 8)
		var result uint64
		switch kind {
		case 0, 2, 4, 6, 8, 16, 17, 18, 19:
			unsigned := u && (kind < 16 || kind >= 18)
			if unsigned {
				result = x >> right
			} else {
				result = uint64(int64(sext(x, w)) >> right)
			}
			if kind&4 != 0 || kind >= 16 && kind&1 != 0 {
				result += x >> (right - 1) & 1
			}
			if kind == 2 || kind == 6 {
				result += prev
			}
			if kind == 8 {
				result |= prev &^ mask(w-uint32(right))
			}
			if kind >= 16 && (kind >= 18 || u) {
				result = c.saturate(result, w/2, unsigned, u)
			}
		case 10:
			result = x << left
			if u {
				result |= prev & mask(uint32(left))
			}
		case 20:
			result = vecInt(x, w, u) << left
		case 28:
			result = fpBits(math.Ldexp(intFP(x, w, u), -right), size)
		case 31:
			result = c.fpInt(math.Ldexp(fpValue(x, size), right), w, u, 3)
		default:
			return ErrIllegal
		}
		set(lane(&out, dest+i*dstSize, dstSize), result)
	}
	c.V[d] = out
	return nil
}

func (c *CPU) reduce(op uint32, num, size int) error {
	d, n := op&31, op>>5&31
	if op&0xffbffc00 == 0x7e30d800 { // FADDP scalar
		size *= 4
		a := fpValue(get(c.V[n][:size]), size)
		b := fpValue(get(lane(&c.V[n], size, size)), size)
		c.V[d] = [16]byte{}
		set(c.V[d][:size], fpBits(a+b, size))
		return nil
	}
	kind := op >> 12 & 31
	u := op&(1<<29) != 0
	var value uint64
	for i := 0; i < num; i += size {
		v := vecInt(get(lane(&c.V[n], i, size)), uint32(size*8), u)
		switch kind {
		case 3, 27:
			value += v
		case 10:
			if i == 0 || int64(v) > int64(value) {
				value = v
			}
		case 26:
			if i == 0 || int64(v) < int64(value) {
				value = v
			}
		default:
			return ErrIllegal
		}
	}
	if kind == 3 {
		size *= 2
	}
	c.V[d] = [16]byte{}
	set(c.V[d][:size], value)
	return nil
}
