package memory

// Admission happens only in serial execution. A parallel View never allocates
// pages. A write fault may replace the only guest reference to a borrowed page.
type Admission func(pages int64, replacing *Space, address uint64) bool

func (s *Space) admit(p *Page, addr uint64, write bool) bool {
	if s.Admit == nil || p.Data != nil && (!write || !p.copyOnWrite()) {
		return true
	}
	var replaced *Space
	if p.Data != nil {
		replaced = s
	}
	if s.Admit(1, replaced, Down(addr)) {
		return true
	}
	s.MemoryFault = true
	s.Fault = addr
	return false
}

// PrepareFork materializes shared anonymous pages before cloning descriptors.
func (s *Space) PrepareFork() bool {
	if s.Admit == nil {
		return true
	}
	var pages int64
	for a, p := range s.Pages {
		if p.Shared && p.Data == nil && s.secrets[a].file == nil {
			pages++
		}
	}
	return pages == 0 || s.Admit(pages, nil, 0)
}

func (s *Space) AddResident(out map[*[PageSize]byte]struct{}, replacing *Space, addr uint64) {
	for a, p := range s.AllPages {
		if p.Data != nil && (s != replacing || a != addr) {
			out[p.Data] = struct{}{}
		}
	}
	if len(s.SharedAnon) > 0 {
		seen := make(map[*SharedFile]bool)
		for _, off := range s.SharedAnon {
			if seen[off.File] {
				continue
			}
			seen[off.File] = true
			for _, p := range off.File.Pages {
				if p != nil && p.Data != nil {
					out[p.Data] = struct{}{}
				}
			}
		}
	}
	if len(s.secrets) > 0 {
		seen := make(map[*Secret]bool)
		for _, m := range s.secrets {
			if !seen[m.file] {
				seen[m.file] = true
				m.file.AddResident(out)
			}
		}
	}
}
func (f *Secret) AddResident(out map[*[PageSize]byte]struct{}) {
	for _, p := range f.pages {
		out[p] = struct{}{}
	}
}
