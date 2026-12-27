package memory

import (
	"cmp"
	"slices"
	"sort"
)

func compareReservations(a, b Reservation) int { return cmp.Compare(a.Start, b.Start) }

// RestoreReservations accepts older snapshots whose fragments were unordered.
func (s *Space) RestoreReservations(ranges []Reservation) {
	slices.SortFunc(ranges, compareReservations)
	s.Reserved = ranges
	s.reservedPages = reservationCharge(ranges)
}

// CoalesceSparse rejoins adjacent pages restored from separate snapshot records.
func (s *Space) CoalesceSparse() {
	kept := s.Reserved[:0]
	for _, r := range s.Reserved {
		if n := len(kept); n > 0 && r.NoReserve {
			last := &kept[n-1]
			_, leftGuard := s.Guards[last.Start]
			_, rightGuard := s.Guards[r.Start]
			if last.NoReserve && last.End == r.Start && last.Prot == r.Prot &&
				!leftGuard && !rightGuard && s.ProtectionKeys[last.Start] == s.ProtectionKeys[r.Start] {
				last.End = r.End
				continue
			}
		}
		kept = append(kept, r)
	}
	s.Reserved = kept
}

// Unpopulated returns the parts of reservations not represented by AllPages.
// Split sparse ranges only when a caller needs a disjoint view, never on fault.
func (s *Space) Unpopulated() []Reservation {
	if !slices.ContainsFunc(s.Reserved, func(r Reservation) bool { return r.NoReserve }) {
		return s.Reserved
	}
	var resident []uint64
	for a, p := range s.Pages {
		if p.backing == noReserve {
			resident = append(resident, a)
		}
	}
	if len(resident) == 0 {
		return s.Reserved
	}
	slices.Sort(resident)
	out := make([]Reservation, 0, len(s.Reserved))
	for _, r := range s.Reserved {
		for len(resident) != 0 && resident[0] < r.End {
			if r.Start < resident[0] {
				gap := r
				gap.End = resident[0]
				out = append(out, gap)
			}
			r.Start = resident[0] + PageSize
			resident = resident[1:]
		}
		if r.Start < r.End {
			out = append(out, r)
		}
	}
	return out
}

func reservationCharge(ranges []Reservation) uint64 {
	var n uint64
	for _, r := range ranges {
		if r.Committed() {
			n += (r.End - r.Start) / PageSize
		}
	}
	return n
}

// Return the first reservation containing or following a.
func (s *Space) reservationIndex(a uint64) int {
	return sort.Search(len(s.Reserved), func(i int) bool { return s.Reserved[i].End > a })
}

func (s *Space) reservation(a uint64) (Reservation, bool) {
	if i := s.reservationIndex(a); i < len(s.Reserved) && s.Reserved[i].Start <= a {
		return s.Reserved[i], true
	}
	return Reservation{}, false
}

func (s *Space) addReservation(ranges ...Reservation) {
	if len(ranges) == 0 {
		return
	}
	i := s.reservationIndex(ranges[0].Start)
	s.Reserved = slices.Insert(s.Reserved, i, ranges...)
	s.reservedPages += reservationCharge(ranges)
}

func (s *Space) release(start, end uint64) {
	if start >= end {
		return
	}
	i := s.reservationIndex(start)
	j := i
	for j < len(s.Reserved) && s.Reserved[j].Start < end {
		r := s.Reserved[j]
		if r.Committed() {
			s.reservedPages -= (min(end, r.End) - max(start, r.Start)) / PageSize
		}
		if r.Start < start {
			s.Reserved[j].End = start
			i++
			if r.End > end {
				r.Start = end
				s.Reserved = slices.Insert(s.Reserved, i, r)
				return
			}
		} else if r.End > end {
			s.Reserved[j].Start = end
			break
		}
		j++
	}
	s.Reserved = slices.Delete(s.Reserved, i, j)
}
