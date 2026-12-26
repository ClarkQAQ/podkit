package x86

import x "golang.org/x/arch/x86/x86asm"

// Standard (non-compacted) XSAVE layout for x87, SSE and PKRU. The holes
// between the legacy components and PKRU belong to unsupported features.
const (
	XStateMask = 1 | 2 | 1<<9
	pkruOffset = 2688
	XStateSize = pkruOffset + 8
)

func (c *CPU) setPKRU(m Memory, value uint32) {
	c.PKRU = value
	if space, ok := m.(interface{ UseKeyRights(uint32) }); ok {
		space.UseKeyRights(value)
	}
}

func (c *CPU) ResetXState(pkru uint32) {
	c.FCW, c.FSW, c.FTW, c.MXCSR, c.PKRU = 0x37f, 0, 0, 0x1f80, pkru
	clear(c.ST[:])
	clear(c.XMM[:])
}

// SaveXState constructs a fresh extended-state image for a signal frame.
func (c *CPU) SaveXState(b []byte) {
	c.SaveFX(b)
	clear(b[512:XStateSize])
	le.PutUint64(b[512:], XStateMask)
	le.PutUint32(b[pkruOffset:], c.PKRU)
}

// RestoreXState applies only selected components. A selected component
// missing from XSTATE_BV is reset to its architectural initial value.
func (c *CPU) RestoreXState(b []byte, mask uint64) bool {
	present := le.Uint64(b[512:])
	if present&^uint64(XStateMask) != 0 {
		return false
	}
	for _, v := range b[520:576] {
		if v != 0 {
			return false
		}
	}
	if mask&2 != 0 && le.Uint32(b[24:])>>16 != 0 {
		return false
	}
	if mask&1 != 0 {
		c.FCW, c.FSW, c.FTW = 0x37f, 0, 0
		clear(c.ST[:])
		if present&1 != 0 {
			c.restoreX87(b)
		}
	}
	if mask&2 != 0 {
		c.MXCSR = le.Uint32(b[24:])
		clear(c.XMM[:])
		if present&2 != 0 {
			c.restoreXMM(b)
		}
	}
	if mask&(1<<9) != 0 {
		c.PKRU = 0
		if present&(1<<9) != 0 {
			c.PKRU = le.Uint32(b[pkruOffset:])
		}
	}
	return true
}

func (s *instruction) xstate() {
	addr := s.addr(s.Args[0].(x.Mem))
	if addr&63 != 0 {
		s.err = ErrProtection
		return
	}
	mask := s.R[ax] & XStateMask
	var b [XStateSize]byte
	if s.Op == x.XSAVE || s.Op == x.XSAVE64 {
		s.SaveXState(b[:])
		// Only update requested state. Unselected components and software
		// bytes can contain data from a previous, disjoint save.
		if !s.m.Read(addr+512, b[512:520]) {
			s.err = ErrFault
			return
		}
		le.PutUint64(b[512:], le.Uint64(b[512:])|mask)
		if mask&1 != 0 {
			s.storeBytes(addr, b[:24])
			s.storeBytes(addr+32, b[32:160])
		}
		if mask&2 != 0 {
			s.storeBytes(addr+24, b[24:32])
			s.storeBytes(addr+160, b[160:416])
		}
		if mask&(1<<9) != 0 {
			s.storeBytes(addr+pkruOffset, b[pkruOffset:])
		}
		s.storeBytes(addr+512, b[512:520])
		return
	}
	if !s.m.Read(addr+512, b[512:576]) ||
		mask&3 != 0 && !s.m.Read(addr, b[:416]) ||
		mask&le.Uint64(b[512:])&(1<<9) != 0 && !s.m.Read(addr+pkruOffset, b[pkruOffset:]) {
		s.err = ErrFault
		return
	}
	if !s.RestoreXState(b[:], mask) {
		s.err = ErrProtection
		return
	}
	if mask&(1<<9) != 0 {
		s.setPKRU(s.m, s.PKRU)
	}
}
