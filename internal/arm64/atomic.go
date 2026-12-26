package arm64

import (
	"bytes"
	"sync"
)

// Serialize atomic read-modify-write instructions across virtual CPUs.
var atomicMu sync.Mutex

// NeedsSerialStep identifies traps and interpreter operations that must
// run after all native blocks have stopped. In particular the interpreter's
// read/modify/write sequence cannot race a native exclusive store.
func NeedsSerialStep(op uint32) bool {
	return op == 0xd4000001 || op&0x3f000000 == 0x08000000 ||
		op&0x3f200c00 == 0x38200000 || op&0xfffff01f == 0xd503301f
}

func (c *CPU) exclusive(op uint32, m Memory) error {
	atomicMu.Lock()
	defer atomicMu.Unlock()
	t, n, t2, s := op&31, op>>5&31, op>>10&31, op>>16&31
	size := op >> 30
	pair := op&(1<<21) != 0
	ordered := op&(1<<23) != 0
	load := op&(1<<22) != 0
	casp := pair && size < 2 && !ordered
	cas := casp || pair && ordered
	if casp {
		if t&1 != 0 || s&1 != 0 {
			return ErrIllegal
		}
		size += 2
		t2 = t + 1
	} else if cas {
		pair = false
	}
	num := 1 << size
	length := num
	if pair {
		length *= 2
	}
	b := c.scratch[:length]
	addr := c.X[n]
	if addr&uint64(length-1) != 0 {
		return ErrFault
	}
	if cas || load || !ordered {
		if !m.Read(addr, b) {
			return ErrFault
		}
	}
	if cas {
		a := get(b[:num])
		var hi uint64
		if pair {
			hi = get(b[num:])
		}
		keep := mask(8 << size)
		if a == c.reg(s)&keep && (!pair || hi == c.reg(s+1)&keep) {
			set(b[:num], c.reg(t))
			if pair {
				set(b[num:], c.reg(t2))
			}
			if !m.Write(addr, b) {
				return ErrFault
			}
		}
		c.put(s, a)
		if pair {
			c.put(s+1, hi)
		}
		return nil
	}
	if load {
		if !ordered {
			c.ExclusiveAddr, c.ExclusiveSize = addr, uint8(length)
			copy(c.ExclusiveData[:], b)
		}
		c.put(t, get(b[:num]))
		if pair {
			c.put(t2, get(b[num:]))
		}
	} else {
		if !ordered {
			valid := c.ExclusiveSize == uint8(length) && c.ExclusiveAddr == addr && bytes.Equal(b, c.ExclusiveData[:length])
			c.ExclusiveSize = 0
			if !valid {
				c.put(s, 1)
				return nil
			}
		}
		set(b[:num], c.reg(t))
		if pair {
			set(b[num:], c.reg(t2))
		}
		if !m.Write(addr, b) {
			return ErrFault
		}
		if !ordered {
			c.put(s, 0)
		}
	}
	return nil
}

func (c *CPU) atomic(op uint32, m Memory) error {
	atomicMu.Lock()
	defer atomicMu.Unlock()
	size := op >> 30
	addr := c.X[op>>5&31]
	b := c.scratch[:1<<size]
	if addr&uint64(len(b)-1) != 0 || !m.Read(addr, b) {
		return ErrFault
	}
	w := uint32(8) << size
	old, arg := get(b), c.reg(op>>16&31)&mask(w)
	var value uint64
	switch op >> 12 & 15 {
	case 0:
		value = old + arg
	case 1:
		value = old &^ arg
	case 2:
		value = old ^ arg
	case 3:
		value = old | arg
	case 4:
		value = uint64(max(int64(sext(old, w)), int64(sext(arg, w))))
	case 5:
		value = uint64(min(int64(sext(old, w)), int64(sext(arg, w))))
	case 6:
		value = max(old, arg)
	case 7:
		value = min(old, arg)
	case 8:
		value = arg
	case 12: // LDAPR
		c.put(op&31, old)
		return nil
	default:
		return ErrIllegal
	}
	set(b, value)
	if !m.Write(addr, b) {
		return ErrFault
	}
	c.put(op&31, old)
	return nil
}
