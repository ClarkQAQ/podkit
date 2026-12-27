package memory

// Use ranges so that fork advice on a sparse reservation stays sparse.
type AdviceRange struct{ Start, End uint64 }

func exclude(ranges []AdviceRange, start, end uint64) []AdviceRange {
	for i, r := range ranges {
		if start >= r.End || end <= r.Start {
			continue
		}
		out := append([]AdviceRange(nil), ranges[:i]...)
		for _, r := range ranges[i:] {
			if start >= r.End || end <= r.Start {
				out = append(out, r)
				continue
			}
			if r.Start < start {
				out = append(out, AdviceRange{r.Start, start})
			}
			if r.End > end {
				out = append(out, AdviceRange{end, r.End})
			}
		}
		return out
	}
	return ranges
}

func (s *Space) SetForkAdvice(start, end uint64, wipe, enable bool) {
	ranges := &s.DontFork
	if wipe {
		ranges = &s.WipeOnFork
	}
	*ranges = exclude(*ranges, start, end)
	if enable {
		*ranges = append(*ranges, AdviceRange{start, end})
	}
}

func moveAdvice(ranges []AdviceRange, src, size, dst uint64) []AdviceRange {
	out := exclude(ranges, src, src+size)
	for _, r := range ranges {
		lo, hi := max(src, r.Start), min(src+size, r.End)
		if lo < hi {
			out = append(out, AdviceRange{dst + (lo - src), dst + (hi - src)})
		}
	}
	return out
}

// A guard denies both data and instruction fetches without changing the
// VMA permissions. mprotect changes the permissions restored on removal.
func (s *Space) SetGuard(start, end uint64, install bool) bool {
	if !install {
		for a, prot := range s.Guards {
			if a >= start && a < end {
				delete(s.Guards, a)
				if !s.Protect(a, PageSize, prot) {
					s.Guards[a] = prot
					return false
				}
			}
		}
		return true
	}
	if (end-start)/PageSize > s.MaxPages {
		return false
	}
	if s.Guards == nil {
		s.Guards = make(map[uint64]uint8)
	}
	s.Discard(start, end-start)
	for a := start; a < end; a += PageSize {
		if _, guarded := s.Guards[a]; guarded {
			continue
		}
		prot, _, _ := s.Mapping(a)
		if !s.Protect(a, PageSize, 0) {
			return false
		}
		s.Guards[a] = prot
	}
	return true
}
