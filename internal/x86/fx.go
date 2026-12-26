package x86

import x "golang.org/x/arch/x86/x86asm"

// SaveFX writes the 512-byte FXSAVE64 image used by rt_sigframe.
func (c *CPU) SaveFX(b []byte) {
	clear(b[:512])
	le.PutUint16(b, c.FCW)
	le.PutUint16(b[2:], c.FSW)
	b[4] = c.FTW
	le.PutUint32(b[24:], c.MXCSR)
	le.PutUint32(b[28:], 0xffff)
	for j := range c.ST {
		copy(b[32+16*j:], c.ST[(int(c.FSW>>11)+j)&7][:])
	}
	for j := range c.XMM {
		copy(b[160+16*j:], c.XMM[j][:])
	}
}

func (c *CPU) RestoreFX(b []byte) bool {
	if len(b) < 512 || le.Uint32(b[24:])>>16 != 0 {
		return false
	}
	c.restoreX87(b)
	c.MXCSR = le.Uint32(b[24:])
	c.restoreXMM(b)
	return true
}

func (c *CPU) restoreX87(b []byte) {
	c.FCW, c.FSW, c.FTW = le.Uint16(b), le.Uint16(b[2:]), b[4]
	for j := range c.ST {
		copy(c.ST[(int(c.FSW>>11)+j)&7][:], b[32+16*j:])
	}
}

func (c *CPU) restoreXMM(b []byte) {
	for j := range c.XMM {
		copy(c.XMM[j][:], b[160+16*j:])
	}
}

func (s *instruction) fenv() {
	addr := s.addr(s.Args[0].(x.Mem))
	switch s.Op {
	case x.FXSAVE, x.FXSAVE64, x.FXRSTOR, x.FXRSTOR64:
		if addr&15 != 0 {
			s.err = ErrFault
			return
		}
		var b [512]byte
		if s.Op == x.FXSAVE || s.Op == x.FXSAVE64 {
			s.SaveFX(b[:])
			s.storeBytes(addr, b[:])
		} else if !s.m.Read(addr, b[:]) || !s.RestoreFX(b[:]) {
			s.err = ErrFault
		}
		return
	}
	stride := 4
	if s.DataSize == 16 {
		stride = 2
	}
	n := 7 * stride
	if s.Op == x.FNSAVE || s.Op == x.FRSTOR {
		n += 80
	}
	b := make([]byte, n)
	if s.Op == x.FLDENV || s.Op == x.FRSTOR {
		if !s.m.Read(addr, b) {
			s.err = ErrFault
			return
		}
		s.FCW, s.FSW = le.Uint16(b), le.Uint16(b[stride:])
		tag := le.Uint16(b[2*stride:])
		s.FTW = 0
		for j := range s.ST {
			if tag>>(2*j)&3 != 3 {
				s.FTW |= 1 << j
			}
			if s.Op == x.FRSTOR {
				copy(s.ST[(int(s.FSW>>11)+j)&7][:], b[7*stride+10*j:])
			}
		}
		return
	}
	le.PutUint16(b, s.FCW)
	le.PutUint16(b[stride:], s.FSW)
	var tag uint16
	for j, v := range s.ST {
		switch {
		case s.FTW&(1<<j) == 0:
			tag |= 3 << (2 * j)
		case le.Uint16(v[8:])&0x7fff == 0 && le.Uint64(v[:]) == 0:
			tag |= 1 << (2 * j)
		case le.Uint16(v[8:])&0x7fff == 0x7fff || v[7]&128 == 0:
			tag |= 2 << (2 * j)
		}
		if s.Op == x.FNSAVE {
			copy(b[7*stride+10*j:], s.ST[(int(s.FSW>>11)+j)&7][:])
		}
	}
	le.PutUint16(b[2*stride:], tag)
	s.storeBytes(addr, b)
	if s.err == nil {
		if s.Op == x.FNSAVE {
			s.FCW, s.FSW, s.FTW = 0x37f, 0, 0
		} else {
			s.FCW |= 63
		}
	}
}
