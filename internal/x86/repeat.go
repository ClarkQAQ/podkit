package x86

import (
	"encoding/binary"

	"github.com/ClarkQAQ/podkit/internal/memory"
)

// StepBudget batches forward REP moves and stores. Stop at page boundaries
// so faults retain the exact count and string pointers.
func (c *CPU) StepBudget(m *memory.Space, budget int) (int, error) {
	pc := c.RIP
	p := m.FetchPage(pc)
	if p != nil && p[pc&4095] == 0xf3 && c.R[cx] >= 2 && budget >= 2 && c.RFLAGS&DF == 0 {
		if n := c.repeat(m, p[pc&4095:], uint64(budget)); n != 0 {
			return int(n), nil
		}
	}
	d, err := decodePage(m, pc, p)
	if err != nil {
		return 1, err
	}
	return 1, c.Execute(&d.inst, m)
}

func (c *CPU) repeat(m *memory.Space, code []byte, budget uint64) uint64 {
	if len(code) < 2 {
		return 0
	}
	width, length := uint64(4), uint64(2)
	if len(code) >= 3 && (code[1] == 0x48 || code[1] == 0x66) {
		width, length = 8, 3
		if code[1] == 0x66 {
			width = 2
		}
	}
	op := code[length-1]
	switch op {
	case 0xaa, 0xa4:
		width = 1
	case 0xab, 0xa5:
	default:
		return 0
	}
	dst, src := c.R[di], c.R[si]
	count := min(c.R[cx], budget, (4096-(dst&4095))/width)
	move := op == 0xa4 || op == 0xa5
	if move {
		count = min(count, (4096-(src&4095))/width)
		if dst-src < count*width {
			return 0 // overlapping writes can affect later reads
		}
	}
	n := count * width
	if count < 2 || m.Pointer(dst, n, true) == 0 {
		return 0
	}
	p := m.PageAt(dst)
	if p.Shared {
		return 0
	}
	off := dst & 4095
	buf := p.Data[off : off+n]
	if move {
		q := m.PageAt(src)
		if q == nil || q.Data == nil || q.Prot&memory.Read == 0 || q.Shared {
			return 0
		}
		copy(buf, q.Data[src&4095:])
		c.R[si] += n
	} else if c.R[ax] == 0 {
		clear(buf)
	} else {
		var pattern [8]byte
		binary.LittleEndian.PutUint64(pattern[:], c.R[ax])
		copy(buf[:width], pattern[:])
		for done := int(width); done < len(buf); done *= 2 {
			copy(buf[done:], buf[:done])
		}
	}
	c.R[di] += n
	c.R[cx] -= count
	if c.R[cx] == 0 {
		c.RIP += length
	}
	return count
}
