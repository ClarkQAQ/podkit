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

// A large discard visits resident pages in map order. Insert its fragments
// in one batch, then rejoin contiguous holes left by sparse faults.
func (s *Space) mergeDiscarded(first int) {
	if first > 0 {
		first--
	}
	ranges := s.Reserved[first:]
	slices.SortFunc(ranges, compareReservations)
	if len(s.Guards) != 0 || len(s.ProtectionKeys) != 0 {
		return
	}
	kept := ranges[:0]
	for _, r := range ranges {
		if n := len(kept); n > 0 && r.NoReserve {
			last := &kept[n-1]
			if last.NoReserve && last.End == r.Start && last.Prot == r.Prot {
				last.End = r.End
				continue
			}
		}
		kept = append(kept, r)
	}
	s.Reserved = s.Reserved[:first+len(kept)]
}
