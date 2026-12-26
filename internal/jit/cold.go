package jit

import (
	"encoding/binary"

	"github.com/ClarkQAQ/podkit/internal/arm64"
	"github.com/ClarkQAQ/podkit/internal/memory"
)

// A Go pointer cache for the interpreter. Writes go through Space.Pointer
// on a miss so protection, lazy allocation and private copies still apply.
type coldTLB struct {
	version uint64
	pages   [64]struct {
		r, w uint64
		data *[pageSize]byte
	}
}

func (e *Engine) coldPage(m *memory.Space, addr uint64, write bool) *[pageSize]byte {
	base := addr &^ memory.Mask
	x := &e.quick.pages[(base>>12)&63]
	tag := x.r
	if write {
		tag = x.w
	}
	if tag == base+1 && e.quick.version == m.Version {
		return x.data
	}
	return e.slowPage(m, base, write)
}

func (e *Engine) slowPage(m *memory.Space, base uint64, write bool) *[pageSize]byte {
	x := &e.quick.pages[(base>>12)&63]
	if m.Pointer(base, pageSize, write) == 0 {
		return nil
	}
	if e.quick.version != m.Version {
		e.quick.version = m.Version
		clear(e.quick.pages[:])
	}
	x.w = 0
	x.r = 0
	if write {
		x.w = base + 1
	}
	p := m.PageAt(base)
	if p.Prot&memory.Read != 0 {
		x.r = base + 1
	}
	x.data = p.Data
	return x.data
}

// RunCold executes common instructions directly from an immutable code
// page. Keep the PC local until a fault, a full CPU step, or dispatch to
// native code. A store to executable memory always takes the full step.
func (e *Engine) RunCold(c *arm64.CPU, m *memory.Space, budget int) (pc uint64, op uint32, count int, err error) {
	current := c.PC
	cv := m.CodeVersion
	code := e.ColdCode()
	for len(code) >= 4 && count < budget {
		pc = current
		count++
		op = binary.LittleEndian.Uint32(code)
		next := pc + 4
		d, n := op&31, op>>5&31
		switch op >> 24 {
		case 0xaa, 0x2a:
			if op&0x7fe0ffe0 != 0x2a0003e0 || op>>16&31 == 31 || d == 31 {
				goto fallback
			}
			v := c.X[op>>16&31]
			if op>>31 == 0 {
				v = uint64(uint32(v))
			}
			c.X[d] = v
		case 0x91, 0xd1, 0x11, 0x51:
			if op&(1<<23) != 0 {
				goto fallback
			}
			val := uint64(op>>10&4095) << (12 * (op >> 22 & 1))
			if op>>30&1 != 0 {
				val = -val
			}
			val += c.X[n]
			if op>>31 == 0 {
				val = uint64(uint32(val))
			}
			c.X[d] = val
		case 0x52, 0xd2:
			if op&0x800000 == 0 || d == 31 || op>>31 == 0 && op>>22&1 != 0 {
				goto fallback
			}
			c.X[d] = uint64(op>>5&65535) << ((op >> 21 & 3) * 16)
		case 0x38, 0x39, 0x78, 0x79, 0xb8, 0xb9, 0xf8, 0xf9:
			if op>>23&1 != 0 || d == 31 {
				goto fallback
			}
			addr := c.X[n]
			var update uint64
			writeback := false
			if op>>24&1 == 1 {
				addr += uint64(op>>10&4095) << (op >> 30)
			} else if op>>21&1 == 0 {
				writeback = op>>10&1 != 0
				update = addr + displacement(op>>12, 9)
				if op>>10&3 != 1 {
					addr = update
				}
			} else if op>>10&3 == 2 && op>>13&7 == 3 && op>>16&31 != 31 {
				addr += c.X[op>>16&31] << ((op >> 12 & 1) * (op >> 30))
			} else {
				goto fallback
			}
			store := op>>22&1 == 0
			if addr&memory.Mask > pageSize-8 {
				goto fallback
			}
			data := e.coldPage(m, addr, store)
			if data == nil {
				goto fallback
			}
			p := data[addr&memory.Mask:][:8]
			switch (op>>30)<<1 | (op >> 22 & 1) { // size and load bit
			case 7:
				c.X[d] = binary.LittleEndian.Uint64(p)
			case 6:
				binary.LittleEndian.PutUint64(p, c.X[d])
			case 5:
				c.X[d] = uint64(binary.LittleEndian.Uint32(p))
			case 4:
				binary.LittleEndian.PutUint32(p, uint32(c.X[d]))
			case 3:
				c.X[d] = uint64(binary.LittleEndian.Uint16(p))
			case 2:
				binary.LittleEndian.PutUint16(p, uint16(c.X[d]))
			case 1:
				c.X[d] = uint64(p[0])
			case 0:
				p[0] = byte(c.X[d])
			}
			if writeback {
				c.X[n] = update
			}
		case 0xa9, 0xa8:
			t := op >> 10 & 31
			if t == 31 || d == 31 {
				goto fallback
			}
			addr := c.X[n]
			updated := addr + displacement(op>>15, 7)*8
			if op>>23&3 != 1 {
				addr = updated
			}
			if addr&memory.Mask > pageSize-16 {
				goto fallback
			}
			store := op>>22&1 == 0
			data := e.coldPage(m, addr, store)
			if data == nil {
				goto fallback
			}
			p := data[addr&memory.Mask:][:16]
			if store {
				binary.LittleEndian.PutUint64(p, c.X[d])
				binary.LittleEndian.PutUint64(p[8:], c.X[t])
			} else {
				c.X[d] = binary.LittleEndian.Uint64(p)
				c.X[t] = binary.LittleEndian.Uint64(p[8:])
			}
			if op>>23&1 != 0 {
				c.X[n] = updated
			}
		case 0x8b, 0xcb, 0x0b, 0x4b:
			if op>>21&7 != 0 || n == 31 || d == 31 || op>>16&31 == 31 {
				goto fallback
			}
			s := op >> 10 & 63
			if op>>31 == 0 && s >= 32 {
				goto fallback
			}
			b := c.X[op>>16&31] << s
			if op>>30&1 != 0 {
				b = -b
			}
			b += c.X[n]
			if op>>31 == 0 {
				b = uint64(uint32(b))
			}
			c.X[d] = b
		case 0x14, 0x15, 0x16, 0x17, 0x94, 0x95, 0x96, 0x97:
			if op>>31 != 0 {
				c.X[30] = next
			}
			next = pc + displacement(op, 26)*4
		case 0xd6:
			if n == 31 {
				goto fallback
			}
			next = c.X[n]
			switch op & 0xfffffc1f {
			case 0xd61f0000, 0xd65f0000:
			case 0xd63f0000:
				c.X[30] = pc + 4
			default:
				goto fallback
			}
		case 0x90, 0xb0, 0xd0, 0xf0:
			if d == 31 {
				goto fallback
			}
			c.X[d] = pc&^memory.Mask + displacement((op>>5&0x7ffff)<<2|op>>29&3, 21)<<12
		case 0xeb, 0x6b, 0x71, 0xf1:
			if d != 31 {
				goto fallback
			}
			a := c.X[n]
			var b uint64
			if op>>24&31 == 17 {
				if op>>23&1 != 0 {
					goto fallback
				}
				b = uint64(op>>10&4095) << (12 * (op >> 22 & 1))
			} else {
				if op&0xe0fc00 != 0 || op>>16&31 == 31 || n == 31 {
					goto fallback
				}
				b = c.X[op>>16&31]
			}
			if op>>31 == 0 {
				a <<= 32
				b <<= 32
			}
			x := a - b
			flags := (x>>32)&0x80000000 | ((a^b)&(a^x)>>63)<<28
			if a >= b {
				flags |= 1 << 29
			}
			if x == 0 {
				flags |= 1 << 30
			}
			c.NZCV = flags
		case 0x54:
			if op&16 != 0 {
				goto fallback
			}
			f := c.NZCV & 0xf0000000
			if (conditions[f>>28]>>d)&1 != 0 {
				next = pc + displacement(op>>5, 19)*4
			}
		case 0xb4, 0xb5, 0x34, 0x35:
			if d == 31 {
				goto fallback
			}
			v := c.X[d]
			if op>>31 == 0 {
				v = uint64(uint32(v))
			}
			if (op>>24&1 != 0) == (v != 0) {
				next = pc + displacement(op>>5, 19)*4
			}
		default:
			goto fallback
		}
		current = next
	advance:
		if current == pc+4 {
			code = code[4:]
		} else {
			code = e.ColdBranch(current)
		}
		continue
	fallback:
		c.PC = pc
		err = c.Step(op, m)
		current = c.PC
		if err != nil || m.CodeVersion != cv {
			return
		}
		goto advance
	}
	c.PC = current
	return
}

// Each row is indexed by NZCV. Bit i is set when condition i holds.
var conditions = [16]uint16{0xd6aa, 0xea6a, 0xd5a6, 0xe966, 0xe6a9, 0xea69, 0xe6a5, 0xea65, 0xea9a, 0xd65a, 0xe996, 0xd556, 0xea99, 0xe659, 0xea95, 0xe655}
