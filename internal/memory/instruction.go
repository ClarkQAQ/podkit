package memory

// FetchByte checks execution permission without reading the next instruction.
func (s *Space) FetchByte(addr uint64) (byte, bool) {
	p := s.PageAt(addr)
	if p != nil && p.Data == nil && p.Prot&Exec != 0 && (s.Traps != nil || s.secrets != nil) && s.specialFault(addr, p, Exec) {
		return 0, false
	}
	if p == nil || p.Prot&Exec == 0 || p.Data == nil {
		s.Fault = addr
		return 0, false
	}
	return p.Data[addr&Mask], true
}

// FetchPage accepts unaligned instruction pointers on variable-width ISAs.
func (s *Space) FetchPage(addr uint64) *[PageSize]byte {
	return s.CodePage(Down(addr))
}

// WriteAtomic gives an instruction precise faults. A store straddling pages
// must not modify the first page if the second page faults.
func (s *Space) WriteAtomic(addr uint64, data []byte) bool {
	n := uint64(len(data))
	if n > PageSize-(addr&Mask) {
		if !Valid(addr, n) {
			s.Fault = addr
			return false
		}
		for a := addr; a < addr+n; a = Down(a) + PageSize {
			p := s.PageAt(a)
			if p == nil {
				p = s.faultPage(Down(a))
			}
			if p == nil || p.Prot&Write == 0 {
				s.Fault = a
				return false
			}
			if (s.KeyRights != 0 || s.Traps != nil || s.secrets != nil) && s.specialFault(a, p, Write) {
				return false
			}
		}
	}
	return s.put(addr, data, Write)
}
