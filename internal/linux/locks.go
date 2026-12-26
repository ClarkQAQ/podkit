package linux

import (
	"math"
	"slices"
)

// Positive owners are POSIX file tables. Negative owners identify open
// file descriptions and therefore survive dup, fork and close of an alias.
type lockTable struct {
	NextOFD int
	Records map[uint64][]recordLock
	flocks  map[*file]uint64
}

type recordLock struct {
	Owner      int
	Kind       uint16
	Start, End int64 // Inclusive. MaxInt64 extends through EOF.
}

func (t *task) lockOwner() int {
	if t.FileGroup != 0 {
		return t.FileGroup
	}
	return t.ID
}

func (l *lockTable) store(ino uint64, records []recordLock) {
	if len(records) == 0 {
		delete(l.Records, ino)
		return
	}
	if l.Records == nil {
		l.Records = make(map[uint64][]recordLock)
	}
	l.Records[ino] = records
}

func (l *lockTable) dropRecords(f *file, owner int) {
	ino := f.node.Stat().Ino
	records := slices.DeleteFunc(l.Records[ino], func(lock recordLock) bool {
		return lock.Owner == owner
	})
	l.store(ino, records)
}

func (f *file) releaseLocks() {
	if f.ofd != 0 {
		f.locks.dropRecords(f, f.ofd)
	}
	if f.lock != 0 {
		delete(f.locks.flocks, f)
	}
}

func (l *lockTable) trackLocks(f *file, ino uint64) {
	f.locks = l
	if f.lock != 0 {
		if l.flocks == nil {
			l.flocks = make(map[*file]uint64)
		}
		l.flocks[f] = ino
	}
}

func (t *task) flock(f *file, flags uint64) int64 {
	if f == nil || f.node == nil || f.flags&0x200000 != 0 {
		return -9
	}
	mode := flags &^ 4
	if mode != 1 && mode != 2 && mode != 8 {
		return -22
	}
	// A conversion drops the old lock before it competes for the new one.
	delete(t.locks.flocks, f)
	f.lock = 0
	if mode == 8 {
		return 0
	}
	ino := f.node.Stat().Ino
	for other, id := range t.locks.flocks {
		if ino == id && (mode == 2 || other.lock == 2) {
			if flags&4 != 0 {
				return -11
			}
			return t.block()
		}
	}
	f.lock = mode
	t.locks.trackLocks(f, ino)
	return 0
}

func (t *task) lockCycle(owner int) bool {
	for n := len(t.tasks); n > 0 && owner > 0; n-- {
		if owner == t.lockOwner() {
			return true
		}
		next := 0
		for _, p := range t.tasks {
			if p.lockOwner() == owner && p.LockWait != 0 && !p.Exited {
				next = p.LockWait
				break
			}
		}
		owner = next
	}
	return false
}

func (t *task) recordLock(f *file, op, ptr uint64) int64 {
	t.LockWait = 0
	if f.node == nil || f.flags&0x200000 != 0 {
		return -9
	}
	var buf [32]byte
	if !t.Read(ptr, buf[:]) {
		return -14
	}
	kind := le.Uint16(buf[:])
	query := op == 5 || op == 36
	if kind > 2 || query && kind == 2 {
		return -22
	}
	if !query && (kind == 0 && f.flags&3 == 1 || kind == 1 && f.flags&3 == 0) {
		return -9
	}
	info := f.node.Stat()
	start, length := int64(le.Uint64(buf[8:])), int64(le.Uint64(buf[16:]))
	switch le.Uint16(buf[2:]) {
	case 0:
	case 1:
		start += f.offset
	case 2:
		start += info.Size
	default:
		return -22
	}
	if start < 0 {
		return -22
	}
	end := int64(math.MaxInt64)
	if length < 0 {
		end, start = start-1, start+length
		if start < 0 {
			return -22
		}
	} else if length > 0 {
		end = start + length - 1
		if end < start {
			return -75
		}
	}
	owner := t.lockOwner()
	if op >= 36 {
		if le.Uint32(buf[24:]) != 0 {
			return -22
		}
		if f.ofd == 0 {
			t.locks.NextOFD--
			f.ofd = t.locks.NextOFD
			f.locks = &t.locks
		}
		owner = f.ofd
	}
	records := t.locks.Records[info.Ino]
	if kind != 2 {
		for _, l := range records {
			if l.Owner == owner || l.End < start || l.Start > end || l.Kind|kind == 0 {
				continue
			}
			if query {
				le.PutUint16(buf[:], l.Kind)
				le.PutUint16(buf[2:], 0)
				le.PutUint64(buf[8:], uint64(l.Start))
				var size int64
				if l.End != math.MaxInt64 {
					size = l.End - l.Start + 1
				}
				le.PutUint64(buf[16:], uint64(size))
				le.PutUint32(buf[24:], uint32(max(-1, l.Owner)))
				return t.copyout(ptr, buf[:])
			}
			if op != 7 && op != 38 {
				return -11
			}
			if op == 7 && t.lockCycle(l.Owner) {
				return -35
			}
			t.LockWait = l.Owner
			return t.block()
		}
	}
	if query {
		return t.copyout(ptr, []byte{2, 0})
	}
	next := make([]recordLock, 0, len(records)+1)
	for _, l := range records {
		if l.Owner == owner && l.Kind == kind && l.End >= start-1 && l.Start-1 <= end {
			start, end = min(start, l.Start), max(end, l.End)
			continue
		}
		if l.Owner != owner || l.End < start || l.Start > end {
			next = append(next, l)
			continue
		}
		if l.Start < start {
			next = append(next, recordLock{owner, l.Kind, l.Start, start - 1})
		}
		if l.End > end {
			next = append(next, recordLock{owner, l.Kind, end + 1, l.End})
		}
	}
	if kind != 2 {
		next = append(next, recordLock{owner, kind, start, end})
	}
	t.locks.store(info.Ino, next)
	return 0
}
