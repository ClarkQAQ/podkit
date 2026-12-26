package jit

type access struct {
	rt, rt2, rn, rm                              uint32
	size, kind, extend, scale                    uint32
	offset                                       uint64
	pair, vector, literal, indexed, update, post bool
	zero                                         bool
}

func (a access) bytes() uint32 {
	n := uint32(1) << a.size
	if a.pair {
		n *= 2
	}
	return n
}

func (a access) request() uint32 {
	n := a.bytes()
	if a.kind == 0 {
		n += 256
	}
	return n
}

// Memory operations use the same guest address calculation on both hosts.
// Crossing a page or missing a translation exits before any register write.
func decodeAccess(op uint32, pc uint64) (access, bool) {
	a := access{rt: op & 31, rn: op >> 5 & 31, size: op >> 30, vector: op>>26&1 != 0, kind: op >> 22 & 3}
	switch {
	case op&0x3b000000 == 0x18000000:
		if a.size == 3 {
			return a, false
		}
		a.kind = 1
		if !a.vector && a.size == 2 {
			a.kind = 2
			a.size = 0
		}
		a.size += 2
		a.literal = true
		a.offset = pc + displacement(op>>5, 19)*4
	case op&0x3a000000 == 0x28000000:
		if a.size == 3 {
			return a, false
		}
		a.kind &= 1
		if a.vector {
			a.size += 2
		} else {
			if a.size == 1 {
				if a.kind == 0 {
					return a, false
				}
				a.kind = 2
			}
			a.size = 2 + a.size/2
		}
		a.pair = true
		a.rt2 = op >> 10 & 31
		a.offset = displacement(op>>15, 7) << a.size
		mode := op >> 23 & 3
		a.update, a.post = mode&1 != 0, mode == 1
	case op&0x3a000000 == 0x38000000:
		if a.vector {
			if a.kind&2 != 0 {
				if a.size != 0 {
					return a, false
				}
				a.kind &= 1
				a.size = 4
			}
		} else if a.size >= 2 && a.kind == 3 || a.size == 3 && a.kind == 2 {
			return a, false
		}
		if op>>24&1 != 0 {
			a.offset = uint64(op>>10&4095) << a.size
		} else if op>>21&1 != 0 {
			if op>>10&3 != 2 || op>>14&1 == 0 {
				return a, false
			}
			a.indexed = true
			a.rm = op >> 16 & 31
			a.extend = op >> 13 & 7
			if op>>12&1 != 0 {
				a.scale = a.size
			}
		} else {
			a.offset = displacement(op>>12, 9)
			mode := op >> 10 & 3
			a.update, a.post = mode&1 != 0, mode == 1
		}
	default:
		return a, false
	}
	return a, true
}
