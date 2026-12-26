package arm64

import "encoding/binary"

var le = binary.LittleEndian

func get(b []byte) uint64 {
	switch len(b) {
	case 1:
		return uint64(b[0])
	case 2:
		return uint64(le.Uint16(b))
	case 4:
		return uint64(le.Uint32(b))
	default:
		return le.Uint64(b)
	}
}

func set(b []byte, v uint64) {
	switch len(b) {
	case 1:
		b[0] = byte(v)
	case 2:
		le.PutUint16(b, uint16(v))
	case 4:
		le.PutUint32(b, uint32(v))
	default:
		le.PutUint64(b, v)
	}
}

func (c *CPU) loadReg(dst uint32, b []byte, vec bool, sign uint32) {
	if vec {
		clear(c.V[dst][:])
		copy(c.V[dst][:], b)
		return
	}
	v := get(b)
	if sign >= 2 {
		v = sext(v, uint32(len(b))*8)
		if sign == 3 {
			v = uint64(uint32(v))
		}
	}
	c.put(dst, v)
}

func (c *CPU) storeReg(src uint32, b []byte, vec bool) {
	if vec {
		copy(b, c.V[src][:])
	} else {
		set(b, c.reg(src))
	}
}

func (c *CPU) memory(op uint32, m Memory) error {
	t, n, size, code := op&31, op>>5&31, op>>30, op>>22&3
	vec := op&(1<<26) != 0
	addr := c.X[n]
	var updated uint64
	var writeback bool
	var load bool
	var sign uint32
	switch {
	case op&0x3f000000 == 0x08000000:
		return c.exclusive(op, m)
	case op&0x3b000000 == 0x18000000: // literal
		if size == 3 {
			if vec {
				return ErrIllegal
			}
			return nil // PRFM
		}
		addr = c.PC + sext(uint64(op>>5), 19)<<2
		load = true
		if !vec && size == 2 {
			sign, size = 2, 0
		}
		size += 2
	case op&0x3a000000 == 0x28000000: // LDP/STP
		load = code&1 != 0
		if size == 3 {
			return ErrIllegal
		}
		if vec {
			size += 2
		} else {
			if size == 1 {
				if !load {
					return ErrIllegal
				}
				sign = 2
			}
			size = 2 + size/2
		}
		mode := op >> 23 & 3
		updated = addr + sext(uint64(op>>15), 7)<<size
		if mode != 1 {
			addr = updated
		}
		writeback = mode&1 != 0
		t2 := op >> 10 & 31
		num := 1 << size
		b := c.scratch[:num*2]
		if load {
			if !m.Read(addr, b) {
				return ErrFault
			}
			c.loadReg(t, b[:num], vec, sign)
			c.loadReg(t2, b[num:], vec, sign)
		} else {
			c.storeReg(t, b[:num], vec)
			c.storeReg(t2, b[num:], vec)
			if !m.Write(addr, b) {
				return ErrFault
			}
		}
		if writeback {
			c.X[n] = updated
		}
		return nil
	case op&0x3b200c00 == 0x38200000 && !vec:
		return c.atomic(op, m)
	case op&0x3a000000 == 0x38000000, op&0x3f200c00 == 0x19000000:
		if vec {
			if code&2 != 0 {
				if size != 0 {
					return ErrIllegal
				}
				size = 4
			}
			load = code&1 != 0
		} else {
			if size == 3 && code == 2 {
				return nil
			} // PRFM
			if size >= 2 && code == 3 {
				return ErrIllegal
			}
			load, sign = code != 0, code
		}
		switch {
		case op>>24&63 == 0x19: // LDAPUR/STLUR
			addr += sext(uint64(op>>12), 9)
		case op&(1<<24) != 0:
			addr += uint64(op>>10&4095) << size
		case op&(1<<21) != 0:
			if op>>10&3 != 2 || op&(1<<14) == 0 {
				return ErrIllegal
			}
			index := extend(c.reg(op>>16&31), op>>13)
			if op&(1<<12) != 0 {
				index <<= size
			}
			addr += index
		default:
			mode := op >> 10 & 3
			updated = addr + sext(uint64(op>>12), 9)
			if mode != 1 {
				addr = updated
			}
			writeback = mode&1 != 0
		}
	case op&0xbe000000 == 0x0c000000:
		return c.structure(op, m)
	default:
		return ErrIllegal
	}
	b := c.scratch[:1<<size]
	if load {
		if !m.Read(addr, b) {
			return ErrFault
		}
		c.loadReg(t, b, vec, sign)
	} else {
		c.storeReg(t, b, vec)
		if !m.Write(addr, b) {
			return ErrFault
		}
	}
	if writeback {
		c.X[n] = updated
	}
	return nil
}
