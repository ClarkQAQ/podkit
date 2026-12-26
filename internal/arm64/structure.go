package arm64

// structure transfers one or more SIMD registers, including interleaved
// structures and individual lanes. Commit the base register only on success.
func (c *CPU) structure(op uint32, m Memory) error {
	t, n, r := op&31, op>>5&31, op>>16&31
	base := c.X[n]
	load := op>>22&1 != 0
	num := 8 << (op >> 30 & 1)
	size := 1 << (op >> 10 & 3)
	single := op>>24&1 != 0
	regs, position := 1, 0
	interleaved, replicate := false, false
	if single {
		regs += int(op>>21&1) + 2*int(op>>13&1)
		scale := op >> 14 & 3
		if scale == 3 {
			if !load || op>>12&1 != 0 {
				return ErrIllegal
			}
			replicate = true
		} else {
			position = num - 8 + int(op>>10&7)
			if scale == 2 && op>>10&1 != 0 {
				position--
				scale++
			}
			size = 1 << scale
			if position&(size-1) != 0 {
				return ErrIllegal
			}
		}
	} else {
		switch op >> 12 & 15 {
		case 7:
		case 10:
			regs = 2
		case 6:
			regs = 3
		case 2:
			regs = 4
		case 0, 4, 8:
			regs, interleaved = 4-int(op>>14&3), true
		default:
			return ErrIllegal
		}
	}
	stride := num
	if single {
		stride = size
	}
	total := regs * stride
	b := c.scratch[:total]
	if load && !m.Read(base, b) {
		return ErrFault
	}
	for j := 0; j < regs; j++ {
		v := &c.V[(int(t)+j)&31]
		if load && (!single || replicate) {
			clear(v[:])
		}
		if replicate {
			fill(v, num, size, get(b[j*size:(j+1)*size]))
			continue
		}
		for i := 0; i < stride; i += size {
			offset := j*stride + i
			if interleaved {
				offset = i*regs + j*size
			}
			field := b[offset : offset+size]
			l := lane(v, position+i, size)
			if load {
				copy(l, field)
			} else {
				copy(field, l)
			}
		}
	}
	if !load && !m.Write(base, b) {
		return ErrFault
	}
	if op>>23&1 != 0 {
		delta := uint64(total)
		if r != 31 {
			delta = c.reg(r)
		}
		c.X[n] = base + delta
	}
	return nil
}
