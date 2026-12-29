package memory

// A Trap belongs to the address space, not the backing page. Fork shares
// private bytes until COW, but does not inherit userfaultfd registrations.
type Trap struct {
	Owner                  interface{ Unmapped(addr uint64) }
	Missing, WP, Protected bool
}

// UseKeyRights switches the serial memory view to the running thread. A
// cached JIT pointer from another protection domain must not survive this.
func (s *Space) UseKeyRights(rights uint32) {
	if len(s.ProtectionKeys) == 0 {
		rights &= 3
	}
	if s.KeyRights != rights {
		s.KeyRights = rights
		s.Version++
	}
}

func (s *Space) keyDenied(addr uint64, rights uint32, write bool) bool {
	rights >>= 2 * s.ProtectionKeys[Down(addr)]
	return rights&1 != 0 || write && rights&2 != 0
}

func (s *Space) trapped(addr uint64, p *Page, write bool, rights uint32) bool {
	if rights != 0 && s.keyDenied(addr, rights, write) {
		return true
	}
	if s.Traps == nil {
		return false
	}
	tr := s.Traps[Down(addr)]
	return tr.Missing && p.Data == nil || write && tr.Protected
}

// KeyFault identifies a failed data access before userfaultfd handling.
func (s *Space) KeyFault() (uint8, bool) {
	if s.FaultAccess == 0 || s.FaultAccess == Exec || s.KeyRights == 0 || !s.keyDenied(s.Fault, s.KeyRights, s.FaultAccess == Write) {
		return 0, false
	}
	return s.ProtectionKeys[Down(s.Fault)], true
}

// Secret tracks one inode, including mappings surviving the last descriptor.
// The charge is shared by all inodes belonging to the creating guest UID.
type Secret struct {
	Size    uint64
	Charged *uint64
	pages   map[uint64]*[PageSize]byte
	refs    int
}

type secretMapping struct {
	file   *Secret
	offset uint64
}

func NewSecret(charged *uint64) *Secret {
	return &Secret{Charged: charged, refs: 1, pages: make(map[uint64]*[PageSize]byte)}
}

func (f *Secret) Close() {
	f.refs--
	if f.refs == 0 {
		for _, data := range f.pages {
			clear(data[:])
		}
		*f.Charged -= uint64(len(f.pages))
		f.pages = nil
	}
}

func (s *Space) HasSecrets() bool { return len(s.secrets) > 0 }

// BeginUserCopy scopes user-pointer access to the calling task's address space.
func (s *Space) BeginUserCopy(lockLimit uint64) func() {
	previous, limit := s.userCopy, s.UserLockLimit
	s.userCopy, s.UserLockLimit = true, lockLimit
	return func() { s.userCopy, s.UserLockLimit = previous, limit }
}

func (s *Space) SecretAt(addr uint64) (*Secret, uint64) {
	m := s.secrets[Down(addr)]
	return m.file, m.offset
}

func (s *Space) MapSecret(f *Secret, addr, n, offset uint64, prot uint8) bool {
	if !s.Map(addr, n, prot, true) {
		return false
	}
	if s.secrets == nil {
		s.secrets = make(map[uint64]secretMapping)
	}
	for a := addr; a < addr+n; a += PageSize {
		s.secrets[a] = secretMapping{f, offset + a - addr}
		f.refs++
	}
	return true
}

func (s *Space) removeTrap(a uint64) {
	if tr, ok := s.Traps[a]; ok {
		delete(s.Traps, a)
		if len(s.Traps) == 0 {
			s.Traps = nil
		}
		tr.Owner.Unmapped(a)
	}
}

func (s *Space) removeSpecial(a uint64) {
	delete(s.Memfd, a)
	s.removeTrap(a)
	if m, ok := s.fileMappings[a]; ok {
		delete(s.fileMappings, a)
		m.file.ReleasePage(m.offset)
	}
	if m, ok := s.secrets[a]; ok {
		delete(s.secrets, a)
		if len(s.secrets) == 0 {
			s.secrets = nil
		}
		m.file.Close()
	}
}

// PinnableBytes limits get_user_pages operations to the prefix before the
// first secret mapping. Callers still check permissions and mapped pages.
func (s *Space) PinnableBytes(addr, n uint64) uint64 {
	if !s.HasSecrets() {
		return n
	}
	if _, ok := s.secrets[Down(addr)]; ok {
		return 0
	}
	if n <= PageSize-(addr&Mask) {
		return n
	}
	for a := range s.secrets {
		if a > addr {
			n = min(n, a-addr)
		}
	}
	return n
}

// Guest instructions and copy_to/from_user use the guest mapping. A raw
// kernel pointer cannot access these pages. Aliases share a first-fault charge.
func (s *Space) accessSecret(addr uint64, p *Page, userCopy bool) bool {
	m, ok := s.secrets[Down(addr)]
	if !ok {
		return true
	}
	if !s.UserMode && !userCopy || m.offset >= m.file.Size {
		return false
	}
	if p.Data == nil {
		f := m.file
		data := f.pages[m.offset]
		if data == nil {
			if *f.Charged >= s.UserLockLimit/PageSize {
				return false
			}
			if !s.admit(p, addr, false) {
				return false
			}
			*f.Charged++
			data = new([PageSize]byte)
			f.pages[m.offset] = data
		}
		p.Data = data
	}
	return true
}

func (s *Space) specialFault(addr uint64, p *Page, access uint8) bool {
	copying := s.userCopy && (access == Read || access == Write)
	rights := s.KeyRights
	if access == Exec || access == 0 {
		rights = 0
	}
	if s.trapped(addr, p, access == Write, rights) || p.Shared && !s.accessSecret(addr, p, copying) {
		s.Fault, s.FaultAccess = addr, access
		return true
	}
	return false
}
