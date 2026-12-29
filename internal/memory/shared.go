package memory

// FileMapping tracks only files whose storage depends on live aliases.
type FileMapping interface {
	RetainPage(int64)
	ReleasePage(int64)
}

type fileMapping struct {
	file   FileMapping
	offset int64
}

// BindFile takes ownership of one reference to a file page.
func (s *Space) BindFile(addr uint64, file FileMapping, offset int64) {
	if s.fileMappings == nil {
		s.fileMappings = make(map[uint64]fileMapping)
	}
	s.fileMappings[addr] = fileMapping{file, offset}
}

func (s *Space) AliasFile(src, dst uint64) {
	if m, ok := s.fileMappings[src]; ok {
		m.file.RetainPage(m.offset)
		s.fileMappings[dst] = m
	}
}

// A shared anonymous VMA has file offsets even when no file descriptor
// exists. Remapping or unmapping one alias must preserve the backing pages.
type SharedFile struct{ Pages []*Page }

type SharedOffset struct {
	File  *SharedFile
	Index int
}

func (s *Space) BindAnonymous(addr, n uint64) {
	if s.SharedAnon == nil {
		s.SharedAnon = make(map[uint64]SharedOffset)
	}
	file := &SharedFile{Pages: make([]*Page, Up(n)/PageSize)}
	for i := range file.Pages {
		a := addr + uint64(i)*PageSize
		file.Pages[i] = s.Pages[a]
		s.SharedAnon[a] = SharedOffset{file, i}
	}
}

func (s *Space) RemapAnonymous(addr, n, offset uint64, file *SharedFile) bool {
	if offset+n/PageSize > uint64(len(file.Pages)) {
		return false
	}
	prot := s.Pages[addr].Prot
	for a := addr; a < addr+n; a += PageSize {
		if s.SharedAnon[a].File != file || s.Pages[a].Prot != prot {
			return false
		}
	}
	if s.Admit != nil {
		var pending int64
		for _, p := range file.Pages[offset : offset+n/PageSize] {
			if p.Data == nil {
				pending++
			}
		}
		if pending > 0 && !s.Admit(pending, nil, 0) {
			return false
		}
	}
	if !s.Map(addr, n, prot, true) {
		return false
	}
	for i := range n / PageSize {
		a := addr + i*PageSize
		index := int(offset + i)
		s.Pages[a].Data = file.Pages[index].bytes()
		s.SharedAnon[a] = SharedOffset{file, index}
	}
	return true
}
