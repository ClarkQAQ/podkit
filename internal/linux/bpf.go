package linux

import (
	"bytes"
	"cmp"
	"maps"
	"math/bits"
	"math/rand/v2"
	"slices"

	"github.com/ClarkQAQ/podkit/internal/memory"
)

const (
	bpfCreate            = 0
	bpfLookup            = 1
	bpfUpdate            = 2
	bpfDelete            = 3
	bpfNext              = 4
	bpfInfo              = 15
	bpfLookupDelete      = 21
	bpfFreeze            = 22
	bpfLookupBatch       = 24
	bpfLookupDeleteBatch = 25
	bpfUpdateBatch       = 26
	bpfDeleteBatch       = 27

	bpfHash      = 1
	bpfArray     = 2
	bpfReadOnly  = 1 << 3
	bpfWriteOnly = 1 << 4
	capBPF       = 39
)

// The open file description owns the map. Fork, dup and SCM_RIGHTS share it.
// ARRAY stores only values written by the guest. Every in-range index exists.
type bpfMap struct {
	Kind, ID, KeySize, ValueSize, MaxEntries, Flags uint32
	Name                                            string
	Frozen                                          bool
	Values                                          map[string][]byte
	Seed                                            uint32
	buckets                                         map[uint32][]bpfEntry
	occupied                                        []uint32
}

type bpfEntry struct {
	key   string
	value []byte
}

// Linux allows shorter attributes and larger zero-extended structures.
// Bytes beyond the union and unused fields inside it have different errors.
func (t *task) bpfInput(ptr uint64, size uint32, buf []byte, used int) int64 {
	if size > memory.PageSize {
		return -7
	}
	if int(size) > used {
		var tail [memory.PageSize]byte
		if !t.Read(ptr+uint64(used), tail[:int(size)-used]) {
			return -14
		}
		if tail != [memory.PageSize]byte{} {
			return -7
		}
	}
	if !t.Read(ptr, buf[:min(len(buf), int(size))]) {
		return -14
	}
	return 0
}

func (t *task) bpf(cmd, ptr, size, common, commonSize uint64) int64 {
	var attr [168]byte
	if err := t.bpfInput(ptr, uint32(size), attr[:], len(attr)); err != 0 {
		return err
	}
	cmd = uint64(uint32(cmd))
	if cmd&65536 != 0 {
		var log [20]byte
		if err := t.bpfInput(common, uint32(commonSize), log[:], len(log)); err != 0 {
			return err
		}
		if log != [20]byte{} {
			return -95
		}
		cmd &^= 65536
	}
	var end int
	switch cmd {
	case bpfCreate:
		end = 92
	case bpfLookup, bpfUpdate, bpfLookupDelete:
		end = 32
	case bpfDelete, bpfInfo:
		end = 16
	case bpfNext:
		end = 24
	case bpfFreeze:
		end = 4
	case bpfLookupBatch, bpfLookupDeleteBatch, bpfUpdateBatch, bpfDeleteBatch:
		end = 56
	case 11, 12, 23, 31: // object ID enumeration
		if le.Uint32(attr[:]) >= 1<<31-1 {
			return -22
		}
		end = 8
	case 14: // BPF_MAP_GET_FD_BY_ID
		if le.Uint32(attr[8:])&^(bpfReadOnly|bpfWriteOnly) != 0 {
			return -22
		}
		end = 12
	case 5: // BPF_PROG_LOAD
		if t.UnprivilegedBPFDisabled != 0 && !t.hasCapability(capBPF) {
			return -1
		}
		kind, count := le.Uint32(attr[:]), le.Uint32(attr[4:])
		if count == 0 || count > 4096 && !t.hasCapability(capBPF) {
			return -7
		}
		if kind != 1 && kind != 8 && !t.hasCapability(capBPF) {
			return -1
		}
		return -95
	case 8, 9, 13, 16, 17, 18, 19, 20, 28, 29, 30, 32, 34:
		if !t.hasCapability(capBPF) && !t.hasCapability(capSysAdmin) {
			return -1
		}
		return -95
	default:
		if cmd >= 39 {
			return -22
		}
		return -95
	}
	for _, v := range attr[end:] {
		if v != 0 {
			return -22
		}
	}
	switch cmd {
	case bpfCreate:
		if t.UnprivilegedBPFDisabled != 0 && !t.hasCapability(capBPF) {
			return -1
		}
		return t.bpfCreateMap(attr[:])
	case 11, 12, 14, 23, 31:
		if !t.hasCapability(capSysAdmin) {
			return -1
		}
		return -95
	}
	fd := le.Uint32(attr[:])
	batch := cmd >= bpfLookupBatch && cmd <= bpfDeleteBatch
	if batch {
		fd = le.Uint32(attr[36:])
	}
	f := t.fds[int(fd)]
	if f == nil {
		if cmd == bpfInfo {
			return -77 // EBADFD
		}
		return -9
	}
	m := f.bpf
	if m == nil {
		return -22
	}
	if cmd == bpfInfo {
		return t.bpfInfo(m, ptr, le.Uint64(attr[8:]), le.Uint32(attr[4:]))
	}
	read := cmd == bpfLookup || cmd == bpfLookupDelete || cmd == bpfNext
	write := cmd == bpfUpdate || cmd == bpfDelete || cmd == bpfLookupDelete || cmd == bpfFreeze
	if batch {
		read = cmd == bpfLookupBatch || cmd == bpfLookupDeleteBatch
		write = cmd != bpfLookupBatch
	}
	if read && f.flags&3 == 1 {
		return -1
	}
	if write && (m.Frozen || f.flags&3 == 0) {
		return -1
	}
	if batch {
		return t.bpfBatch(m, cmd, ptr+32, attr[:])
	}
	if cmd == bpfFreeze {
		m.Frozen = true
		return 0
	}
	keyPtr, valuePtr, flags := le.Uint64(attr[8:]), le.Uint64(attr[16:]), le.Uint64(attr[24:])
	if flags > 2 || cmd != bpfUpdate && flags != 0 {
		return -22
	}
	var key []byte
	if keyPtr != 0 || cmd != bpfNext {
		key = make([]byte, m.KeySize)
		if !t.Read(keyPtr, key) {
			return -14
		}
	}
	if cmd == bpfNext {
		next := m.next(key)
		if next == nil {
			return -2
		}
		return t.copyout(valuePtr, next)
	}
	return t.bpfElement(m, cmd, string(key), valuePtr, flags)
}

func (t *task) bpfCreateMap(a []byte) int64 {
	m := &bpfMap{Kind: le.Uint32(a), KeySize: le.Uint32(a[4:]), ValueSize: le.Uint32(a[8:]), MaxEntries: le.Uint32(a[12:]), Flags: le.Uint32(a[16:])}
	if m.Kind == 0 || m.Kind > 35 || le.Uint32(a[60:]) != 0 || le.Uint64(a[64:]) != 0 {
		return -22
	}
	if node := int32(le.Uint32(a[24:])); m.Flags&4 != 0 && node != 0 && node != -1 {
		return -22
	}
	switch m.Kind {
	case bpfHash, bpfArray:
	case 3, 4, 5, 6, 8, 12, 13, 19, 21, 27, 31, 35:
		return -95
	case 14, 15, 17, 18, 25:
		if !t.hasCapability(12) {
			return -1
		}
		return -95
	default:
		if !t.hasCapability(capBPF) {
			return -1
		}
		return -95
	}
	if m.Flags&(1<<16) != 0 || le.Uint32(a[44:]) != 0 || le.Uint64(a[80:]) != 0 {
		return -95
	}
	if le.Uint32(a[52:]) != 0 && le.Uint32(a[56:]) == 0 {
		return -22
	}
	if le.Uint32(a[56:]) != 0 {
		if t.fds[int(le.Uint32(a[48:]))] == nil {
			return -9
		}
		return -22
	}
	allowed := uint32(4 | bpfReadOnly | bpfWriteOnly | 128 | 256)
	if m.Kind == bpfHash {
		if m.Flags&64 != 0 && !t.hasCapability(capSysAdmin) {
			return -1
		}
		if m.Flags&64 == 0 {
			m.Seed = rand.Uint32()
		}
		allowed |= 1 | 64
	} else {
		if m.KeySize != 4 {
			return -22
		}
		if m.Flags&(1024|4096) != 0 {
			return -95
		}
	}
	if m.Flags&^allowed != 0 || m.Flags&384 == 384 || m.MaxEntries == 0 || m.KeySize == 0 || m.ValueSize == 0 {
		return -22
	}
	if m.ValueSize > 1<<31-1 || m.KeySize > 1<<31-1 || m.Kind == bpfHash && m.MaxEntries > 1<<31 {
		return -7
	}
	element := (uint64(m.ValueSize) + 7) &^ 7
	if m.Kind == bpfHash {
		element += uint64(m.KeySize)
	}
	if uint64(m.MaxEntries) > t.MaxPages*memory.PageSize/element {
		return -12
	}
	name := a[28:44]
	n := bytes.IndexByte(name, 0)
	if n < 0 {
		return -22
	}
	for _, c := range name[:n] {
		if c != '_' && c != '.' && !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return -22
		}
	}
	m.Name = string(name[:n])
	flags := 2
	switch m.Flags & (bpfReadOnly | bpfWriteOnly) {
	case bpfReadOnly:
		flags = 0
	case bpfWriteOnly:
		flags = 1
	case bpfReadOnly | bpfWriteOnly:
		return -22
	}
	m.Flags &^= bpfReadOnly | bpfWriteOnly
	t.bpfID++
	m.ID = t.bpfID
	m.Values = make(map[string][]byte)
	return t.addfd(&file{name: "anon_inode:bpf-map", flags: flags, bpf: m}, 0, true)
}

func (t *task) bpfInfo(m *bpfMap, ptr, out uint64, size uint32) int64 {
	var info [104]byte
	if err := t.bpfInput(out, size, info[:], 100); err != 0 {
		return err
	}
	if le.Uint64(info[88:]) != 0 || le.Uint32(info[96:]) != 0 {
		return -22
	}
	clear(info[:])
	for i, v := range []uint32{m.Kind, m.ID, m.KeySize, m.ValueSize, m.MaxEntries, m.Flags} {
		le.PutUint32(info[i*4:], v)
	}
	copy(info[24:], m.Name)
	n := min(size, uint32(len(info)))
	if !t.Write(out, info[:n]) || !t.Put32(ptr+4, n) {
		return -14
	}
	return 0
}

func (m *bpfMap) next(key []byte) []byte {
	if m.Kind == bpfArray {
		var index uint32
		if key != nil && le.Uint32(key) < m.MaxEntries {
			index = le.Uint32(key) + 1
			if index == m.MaxEntries {
				return nil
			}
		}
		return le.AppendUint32(nil, index)
	}
	// An unknown hash key restarts enumeration. Use the same bucket order
	// as batch lookups even when single and batch operations are interleaved.
	_, known := m.Values[string(key)]
	var start uint32
	if known {
		start = bpfKeyHash(key, m.Seed) & (m.bucketCount() - 1)
	}
	for _, i := range m.hashFrom(start) {
		for _, e := range m.buckets[i] {
			if !known || i > start || e.key > string(key) {
				return []byte(e.key)
			}
		}
	}
	return nil
}

func (t *task) bpfElement(m *bpfMap, cmd uint64, key string, valuePtr, flags uint64) int64 {
	var v []byte
	if cmd == bpfUpdate {
		v = make([]byte, m.ValueSize)
		if !t.Read(valuePtr, v) {
			return -14
		}
	}
	value, exists := m.Values[key]
	if m.Kind == bpfArray {
		if cmd == bpfDelete {
			return -22
		}
		if cmd == bpfLookupDelete {
			return -524 // ENOTSUPP
		}
		if le.Uint32([]byte(key)) >= m.MaxEntries {
			if cmd == bpfUpdate {
				return -7
			}
			return -2
		}
		exists = true
	}
	if cmd == bpfUpdate {
		if flags == 1 && exists {
			return -17
		}
		if flags == 2 && !exists {
			return -2
		}
		if !exists && len(m.Values) >= int(m.MaxEntries) {
			return -7
		}
		m.Values[key] = v
		m.buckets, m.occupied = nil, nil
		return 0
	}
	if !exists {
		return -2
	}
	if cmd == bpfDelete || cmd == bpfLookupDelete {
		delete(m.Values, key)
		m.buckets, m.occupied = nil, nil
	}
	if cmd == bpfDelete {
		return 0
	}
	if value == nil {
		value = make([]byte, m.ValueSize)
	}
	return t.copyout(valuePtr, value)
}

// Linux v7.3's generic batch update only allows LOCK and per-CPU flags.
// Neither applies to these maps. Only the HASH lookup paths check batch.flags.
func (t *task) bpfBatch(m *bpfMap, cmd, countPtr uint64, a []byte) (ret int64) {
	lookup := cmd == bpfLookupBatch || cmd == bpfLookupDeleteBatch
	if m.Kind == bpfArray && (cmd == bpfDeleteBatch || cmd == bpfLookupDeleteBatch) {
		return -524 // ENOTSUPP
	}
	if le.Uint64(a[40:]) != 0 || lookup && m.Kind == bpfHash && le.Uint64(a[48:]) != 0 {
		return -22
	}
	count := le.Uint32(a[32:])
	if count == 0 {
		return 0
	}
	if !t.Put32(countPtr, 0) {
		return -14
	}
	// A kernel userfault retries the syscall from its original attributes.
	// Undo only on suspension. A final EFAULT must retain partial progress.
	var before map[string][]byte
	if len(t.Traps) != 0 {
		if cmd != bpfLookupBatch {
			before = make(map[string][]byte)
		}
		defer func() {
			if ret != -14 || t.FaultAccess == 0 {
				return
			}
			u, _ := t.Traps[memory.Down(t.Fault)].Owner.(*userfault)
			if !u.handlesKernelFault() {
				return
			}
			for key, value := range before {
				if value == nil {
					delete(m.Values, key)
				} else {
					m.Values[key] = value
				}
			}
			m.buckets, m.occupied = nil, nil
			t.Put32(countPtr, count)
		}()
	}
	keys, values := le.Uint64(a[16:]), le.Uint64(a[24:])
	if lookup {
		in, out := le.Uint64(a), le.Uint64(a[8:])
		var cursor [4]byte
		if in != 0 && !t.Read(in, cursor[:]) {
			return -14
		}
		if m.Kind == bpfHash {
			return t.bpfHashBatch(m, cmd == bpfLookupDeleteBatch, le.Uint32(cursor[:]), count, countPtr, out, keys, values, before)
		}
		var prev []byte
		if in != 0 {
			prev = cursor[:]
		}
		var done uint32
		var err int64
		for done < count {
			key := m.next(prev)
			if key == nil {
				err = -2
				break
			}
			if !t.Write(keys, key) || t.bpfElement(m, bpfLookup, string(key), values, 0) != 0 {
				return -14
			}
			prev = key
			done++
			keys += uint64(m.KeySize)
			values += uint64(m.ValueSize)
		}
		if !t.Put32(countPtr, done) || done != 0 && !t.Write(out, prev) {
			return -14
		}
		return err
	}

	op := uint64(bpfUpdate)
	if cmd == bpfDeleteBatch {
		op = bpfDelete
	}
	key := make([]byte, m.KeySize)
	var done uint32
	var err int64
	for done < count {
		if !t.Read(keys, key) {
			err = -14
			break
		}
		k := string(key)
		if before != nil {
			if _, saved := before[k]; !saved {
				before[k] = m.Values[k]
			}
		}
		if err = t.bpfElement(m, op, k, values, 0); err != 0 {
			break
		}
		done++
		keys += uint64(m.KeySize)
		values += uint64(m.ValueSize)
	}
	if !t.Put32(countPtr, done) {
		return -14
	}
	return err
}

// HASH cursors identify a bucket, independent of key size. Keep the derived
// index sparse and rebuild it after a map change or a snapshot restore.
func (m *bpfMap) bucketCount() uint32 {
	return uint32(1) << bits.Len32(m.MaxEntries-1)
}

func (m *bpfMap) hashFrom(start uint32) []uint32 {
	if m.buckets == nil {
		n := m.bucketCount()
		m.buckets = make(map[uint32][]bpfEntry)
		for k, v := range m.Values {
			i := bpfKeyHash([]byte(k), m.Seed) & (n - 1)
			m.buckets[i] = append(m.buckets[i], bpfEntry{k, v})
		}
		for _, bucket := range m.buckets {
			slices.SortFunc(bucket, func(a, b bpfEntry) int { return cmp.Compare(a.key, b.key) })
		}
		m.occupied = slices.Sorted(maps.Keys(m.buckets))
	}
	i, _ := slices.BinarySearch(m.occupied, start)
	return m.occupied[i:]
}

func (t *task) bpfHashBatch(m *bpfMap, remove bool, cursor, count uint32, countPtr, out, keys, values uint64, before map[string][]byte) int64 {
	next := m.bucketCount()
	if cursor >= next {
		return -2
	}
	var done uint32
	err := int64(-2)
	for _, i := range m.hashFrom(cursor) {
		bucket := m.buckets[i]
		if len(bucket) == 0 {
			continue
		}
		if uint32(len(bucket)) > count-done {
			next = i
			err = 0
			if done == 0 {
				err = -28 // ENOSPC
			}
			break
		}
		// Linux removes the entire bucket before either user copy.
		if remove {
			for _, e := range bucket {
				if before != nil {
					before[e.key] = e.value
				}
				delete(m.Values, e.key)
			}
			delete(m.buckets, i)
			if len(m.buckets) == 0 {
				m.occupied = nil
			}
		}
		for _, e := range bucket {
			if !t.Write(keys, []byte(e.key)) {
				return -14
			}
			keys += uint64(m.KeySize)
		}
		for _, e := range bucket {
			if !t.Write(values, e.value) {
				return -14
			}
			values += uint64(m.ValueSize)
		}
		done += uint32(len(bucket))
	}
	if !t.Put32(out, next) || !t.Put32(countPtr, done) {
		return -14
	}
	return err
}

// Jenkins lookup3, shared by Linux jhash and jhash2 on little-endian guests.
func bpfKeyHash(key []byte, seed uint32) uint32 {
	a := 0xdeadbeef + seed + uint32(len(key))
	b, c := a, a
	for len(key) > 12 {
		a += le.Uint32(key)
		b += le.Uint32(key[4:])
		c += le.Uint32(key[8:])
		for _, shift := range [...]int{4, 6, 8, 16, 19, 4} {
			a = (a - c) ^ bits.RotateLeft32(c, shift)
			a, b, c = b, c+b, a
		}
		key = key[12:]
	}
	var tail [12]byte
	copy(tail[:], key)
	a += le.Uint32(tail[:])
	b += le.Uint32(tail[4:])
	c += le.Uint32(tail[8:])
	for _, shift := range [...]int{14, 11, 25, 16, 4, 14, 24} {
		c = (c ^ b) - bits.RotateLeft32(b, shift)
		a, b, c = b, c, a
	}
	return b
}
