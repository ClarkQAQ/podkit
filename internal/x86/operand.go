package x86

import (
	"encoding/binary"

	x "golang.org/x/arch/x86/x86asm"
)

var le = binary.LittleEndian

const (
	ax = iota
	cx
	dx
	bx
	sp
	bp
	si
	di
)

type instruction struct {
	*CPU
	*x.Inst
	m    Memory
	next uint64
	err  error
}

func mask(n int) uint64            { return 1<<n - 1 }
func signed(v uint64, n int) int64 { return int64(v<<(64-n)) >> (64 - n) }

func regWidth(r x.Reg) int {
	switch {
	case r < x.AX:
		return 8
	case r < x.EAX:
		return 16
	case r < x.RAX:
		return 32
	case r <= x.R15:
		return 64
	}
	return 16
}

func (s *instruction) width(a x.Arg) int {
	if r, ok := a.(x.Reg); ok {
		return regWidth(r)
	}
	return s.MemBytes * 8
}

func (c *CPU) set(k, n int, v uint64) {
	if n < 32 {
		c.R[k] = c.R[k]&^mask(n) | v&mask(n)
	} else {
		c.R[k] = v & mask(n)
	}
}

func (s *instruction) reg(r x.Reg) uint64 {
	switch {
	case r == 0:
		return 0
	case r <= x.BL:
		return s.R[r-x.AL] & 255
	case r <= x.BH:
		return s.R[r-x.AH] >> 8 & 255
	case r <= x.R15B:
		return s.R[r-x.SPB+4] & 255
	case r <= x.R15W:
		return s.R[r-x.AX] & 65535
	case r <= x.R15L:
		return uint64(uint32(s.R[r-x.EAX]))
	case r <= x.R15:
		return s.R[r-x.RAX]
	case r == x.EIP:
		return uint64(uint32(s.next))
	case r == x.RIP:
		return s.next
	case r == x.CS:
		return 0x33
	case r == x.SS:
		return 0x2b
	case r >= x.ES && r <= x.GS:
		return 0
	}
	s.err = ErrIllegal
	return 0
}

func (s *instruction) putReg(r x.Reg, v uint64) {
	switch {
	case r >= x.AL && r <= x.BL:
		s.set(int(r-x.AL), 8, v)
	case r >= x.AH && r <= x.BH:
		p := &s.R[r-x.AH]
		*p = *p&^0xff00 | (v&255)<<8
	case r >= x.SPB && r <= x.R15B:
		s.set(int(r-x.SPB+4), 8, v)
	case r >= x.AX && r <= x.R15W:
		s.set(int(r-x.AX), 16, v)
	case r >= x.EAX && r <= x.R15L:
		s.R[r-x.EAX] = uint64(uint32(v))
	case r >= x.RAX && r <= x.R15:
		s.R[r-x.RAX] = v
	case r == x.FS && uint16(v) == 0:
		s.FS = 0
	case r == x.GS && uint16(v) == 0:
		s.GS = 0
	case (r == x.DS || r == x.ES) && uint16(v) == 0:
	default:
		s.err = ErrIllegal
	}
}

func (s *instruction) addr(a x.Mem) uint64 {
	v := uint64(a.Disp) + s.reg(a.Base)
	if a.Index != 0 {
		v += s.reg(a.Index) * uint64(a.Scale)
	}
	if s.AddrSize == 32 {
		v = uint64(uint32(v))
	}
	if s.Op != x.LEA {
		switch a.Segment {
		case x.FS:
			v += s.FS
		case x.GS:
			v += s.GS
		}
	}
	return v
}

func get(b []byte) uint64 {
	switch len(b) {
	case 1:
		return uint64(b[0])
	case 2:
		return uint64(le.Uint16(b))
	case 4:
		return uint64(le.Uint32(b))
	}
	return le.Uint64(b)
}
func put(b []byte, v uint64) {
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

func (s *instruction) load(addr uint64, n int) uint64 {
	if s.err != nil {
		return 0
	}
	if n != 1 && n != 2 && n != 4 && n != 8 {
		s.err = ErrIllegal
		return 0
	}
	b := s.scratch[:n]
	if !s.m.Read(addr, b) {
		s.err = ErrFault
		return 0
	}
	return get(b)
}

type atomicWriter interface {
	WriteAtomic(addr uint64, src []byte) bool
}

func (s *instruction) storeBytes(addr uint64, b []byte) {
	if s.err != nil {
		return
	}
	if addr&4095+uint64(len(b)) > 4096 {
		if m, ok := s.m.(atomicWriter); ok {
			if !m.WriteAtomic(addr, b) {
				s.err = ErrFault
			}
			return
		}
	}
	if !s.m.Write(addr, b) {
		s.err = ErrFault
	}
}

func (s *instruction) store(addr uint64, n int, v uint64) {
	if n != 1 && n != 2 && n != 4 && n != 8 {
		s.err = ErrIllegal
		return
	}
	b := s.scratch[:n]
	put(b, v)
	s.storeBytes(addr, b)
}

func (s *instruction) read(a x.Arg) uint64 {
	switch a := a.(type) {
	case x.Reg:
		return s.reg(a)
	case x.Mem:
		return s.load(s.addr(a), s.MemBytes)
	case x.Imm:
		return uint64(a)
	case x.Rel:
		return s.next + uint64(a)
	}
	s.err = ErrIllegal
	return 0
}

func (s *instruction) write(a x.Arg, v uint64) {
	if s.err != nil {
		return
	}
	switch a := a.(type) {
	case x.Reg:
		s.putReg(a, v)
	case x.Mem:
		s.store(s.addr(a), s.MemBytes, v)
	default:
		s.err = ErrIllegal
	}
}
