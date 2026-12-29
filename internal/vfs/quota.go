package vfs

import (
	"cmp"
	"math"
	"slices"
	"syscall"
	"time"
)

// SetQuotaClock binds all mount namespaces to the guest realtime clock.
// The callback must not acquire the kernel lock while the volume is locked.
func (f *FS) SetQuotaClock(now func() int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.quotaClock = now
}

func (f *FS) quotaNow() int64 {
	if f.quotaClock != nil {
		return f.quotaClock()
	}
	return time.Now().Unix()
}

// Quota holds space (bytes) and inode counts for a user or group.
type Quota struct {
	Space, Inodes QuotaLimit
}

type QuotaLimit struct {
	Hard, Soft, Used, Expires uint64
}

// The backing root owns the accounts, so bind mounts and cloned namespaces
// see the same limits. The volume lock serializes admission and accounting.
type quotaState struct {
	Domains   [2]quotaDomain
	Allocated map[uint64][]quotaExtent
	// The root disk has one byte limit independent of user and group quotas.
	limit, used uint64
	mappings    map[uint64]*FileMapping
}

type quotaDomain struct {
	Disabled bool
	Grace    [2]uint64
	Default  Quota
	Accounts map[uint32]Quota
}

func (m *GuestMount) newQuota() *quotaState {
	if m.QuotaTypes == 0 {
		return nil
	}
	const week = 7 * 24 * 60 * 60
	state := quotaState{Allocated: make(map[uint64][]quotaExtent)}
	for kind := range state.Domains {
		if m.QuotaTypes&(1<<kind) == 0 {
			continue
		}
		d := &state.Domains[kind]
		d.Grace = [2]uint64{week, week}
		d.Default.Space.Hard = m.QuotaBytes[kind]
		d.Default.Inodes.Hard = m.QuotaInodes[kind]
		q := d.Default
		q.Inodes.Used = 1 // mount root
		id := [2]uint32{m.UID, m.GID}[kind]
		d.Accounts = map[uint32]Quota{id: q}
	}
	return &state
}

func (n *Node) quotas() *quotaState {
	if n.guest != nil && n.guest.QuotaTypes != 0 {
		if root := n.fs.files[n.guest.tempBase()]; root != nil {
			return root.quota
		}
	}
	return nil
}

func (n *Node) QuotaEnforce(kind uint32, enable bool) error {
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	d := &n.quotas().Domains[kind]
	if d.Disabled != enable {
		return syscall.EEXIST
	}
	d.Disabled = !enable
	return nil
}

func (n *Node) QuotaGrace(kind, valid uint32, space, inodes uint64) (uint64, uint64) {
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	d := &n.quotas().Domains[kind]
	if valid&1 != 0 {
		d.Grace[0] = space
	}
	if valid&2 != 0 {
		d.Grace[1] = inodes
	}
	return d.Grace[0], d.Grace[1]
}

func (d *quotaDomain) get(id uint32) Quota {
	if q, ok := d.Accounts[id]; ok {
		return q
	}
	// Even queries acquire a dquot that GETNEXTQUOTA can enumerate.
	d.Accounts[id] = d.Default
	return d.Default
}

func (n *Node) GetQuota(kind, id uint32, next bool) (Quota, uint32, error) {
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	d := &n.quotas().Domains[kind]
	if next {
		found := uint32(math.MaxUint32)
		for k := range d.Accounts {
			if k >= id && k < found {
				found = k
			}
		}
		if found == math.MaxUint32 {
			return Quota{}, 0, syscall.ENOENT
		}
		id = found
	}
	return d.get(id), id, nil
}

func (l *QuotaLimit) set(v QuotaLimit, limits, usage, expiry bool, grace uint64, now int64) {
	if limits {
		l.Hard, l.Soft = v.Hard, v.Soft
	}
	if usage {
		l.Used = v.Used
	}
	if l.Soft == 0 || l.Used <= l.Soft {
		l.Expires = 0
	} else if expiry {
		l.Expires = v.Expires
	} else if limits || usage {
		l.Expires = uint64(now) + grace
	}
}

func (d *quotaDomain) store(id uint32, q Quota) {
	if q == d.Default {
		delete(d.Accounts, id)
	} else {
		d.Accounts[id] = q
	}
}

func (n *Node) SetQuota(kind, id, valid uint32, v Quota) error {
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	d := &n.quotas().Domains[kind]
	q := d.get(id)
	if valid&1 != 0 && max(v.Space.Hard, v.Space.Soft) > math.MaxInt64 || valid&4 != 0 && max(v.Inodes.Hard, v.Inodes.Soft) > math.MaxInt64 {
		return syscall.ERANGE
	}
	// QIF_* selects limits, current usage and expiration separately.
	now := n.fs.quotaNow()
	q.Space.set(v.Space, valid&1 != 0, valid&2 != 0, valid&16 != 0, d.Grace[0], now)
	q.Inodes.set(v.Inodes, valid&4 != 0, valid&8 != 0, valid&32 != 0, d.Grace[1], now)
	d.Accounts[id] = q
	return nil
}

func (l QuotaLimit) available(now int64) uint64 {
	limit := uint64(math.MaxUint64)
	if l.Hard != 0 {
		limit = l.Hard
	}
	if l.Expires != 0 && now >= int64(l.Expires) {
		limit = min(limit, l.Soft)
	}
	return limit - min(l.Used, limit)
}

func (l *QuotaLimit) add(amount, grace uint64, disabled bool, now int64) {
	l.Used += amount
	if !disabled && l.Soft != 0 && l.Used > l.Soft && l.Expires == 0 {
		l.Expires = uint64(now) + grace
	}
}

func (l *QuotaLimit) release(amount uint64) {
	l.Used -= min(l.Used, amount)
	if l.Used <= l.Soft {
		l.Expires = 0
	}
}

// A transfer moves all charges for an inode, but only between changed IDs.
func (n *Node) chargeInode(uid, gid uint32, transfer, exempt bool) error {
	state := n.quotas()
	if state == nil {
		return nil
	}
	var bytes uint64
	var old [2]uint32
	if transfer {
		old = [2]uint32{n.inode.UID, n.inode.GID}
		bytes = state.chargedBytes(n.inode.Ino)
	}
	now := n.fs.quotaNow()
	ids := [2]uint32{uid, gid}
	for kind, id := range ids {
		d := &state.Domains[kind]
		if d.Accounts == nil || transfer && id == old[kind] || exempt || d.Disabled {
			continue
		}
		q := d.get(id)
		if q.Inodes.available(now) == 0 || bytes > q.Space.available(now) {
			return syscall.EDQUOT
		}
	}
	for kind, id := range ids {
		d := &state.Domains[kind]
		if d.Accounts == nil || transfer && id == old[kind] {
			continue
		}
		if transfer {
			d.release(old[kind], bytes, 1)
		}
		q := d.get(id)
		q.Inodes.add(1, d.Grace[1], d.Disabled, now)
		q.Space.add(bytes, d.Grace[0], d.Disabled, now)
		d.store(id, q)
	}
	return nil
}

func (d *quotaDomain) release(id uint32, bytes, inodes uint64) {
	q := d.get(id)
	q.Space.release(bytes)
	q.Inodes.release(inodes)
	d.store(id, q)
}

func (n *Node) releaseInode() {
	if n.inode.Nlink != 0 {
		return
	}
	state := n.pageQuota()
	if state == nil {
		return
	}
	for open := range n.fs.opened {
		if open.inode == n.inode {
			return
		}
	}
	bytes := state.chargedBytes(n.inode.Ino)
	delete(state.Allocated, n.inode.Ino)
	if state.limit != 0 {
		state.used -= bytes
		delete(n.fs.orphans, n.inode.Ino)
		return
	}
	for kind, id := range [2]uint32{n.inode.UID, n.inode.GID} {
		if d := &state.Domains[kind]; d.Accounts != nil {
			d.release(id, bytes, 1)
		}
	}
}

// Sorted half-open ranges of page numbers cover both writes and fallocate.
// Even huge KEEP_SIZE reservations need no data pages until first access.
type quotaExtent struct{ Start, End int64 }

func (s *quotaState) chargedBytes(ino uint64) uint64 {
	var size uint64
	for _, r := range s.Allocated[ino] {
		size += uint64(r.End-r.Start) * pageSize
	}
	return size
}

func (n *Node) reserve(start, end int64, partial, exempt bool) (int64, error) {
	state := n.pageQuota()
	if state == nil {
		return end, nil
	}
	if state.limit != 0 {
		end, used, err := state.allocate(n.inode.Ino, start, end, state.remaining(), partial, syscall.ENOSPC)
		state.used += used
		return end, err
	}
	now := n.fs.quotaNow()
	ids := [2]uint32{n.inode.UID, n.inode.GID}
	budget := uint64(math.MaxUint64)
	for k, id := range ids {
		d := &state.Domains[k]
		if d.Accounts != nil && !d.Disabled && !exempt {
			budget = min(budget, d.get(id).Space.available(now))
		}
	}
	end, used, err := state.allocate(n.inode.Ino, start, end, budget, partial, syscall.EDQUOT)
	if used != 0 {
		for k, id := range ids {
			d := &state.Domains[k]
			if d.Accounts != nil {
				q := d.get(id)
				q.Space.add(used, d.Grace[0], d.Disabled, now)
				d.store(id, q)
			}
		}
	}
	return end, err
}

func (state *quotaState) allocate(ino uint64, start, end int64, budget uint64, partial bool, full error) (int64, uint64, error) {
	first, last := start/pageSize, (end-1)/pageSize+1
	ranges := state.Allocated[ino]
	i, _ := slices.BinarySearchFunc(ranges, first, func(r quotaExtent, page int64) int { return cmp.Compare(r.End, page) })
	j, cursor := i, first
	var used uint64
	var err error
	for cursor < last {
		gapEnd := last
		if j < len(ranges) {
			gapEnd = min(gapEnd, ranges[j].Start)
		}
		if gapEnd > cursor {
			want := uint64(gapEnd-cursor) * pageSize
			if want > budget-used {
				if !partial {
					return start, 0, full
				}
				fit := (budget - used) / pageSize
				last = cursor + int64(fit)
				if last == first {
					return start, 0, full
				}
				used += fit * pageSize
				end, err = last*pageSize, full
				break
			}
			used += want
		}
		if j == len(ranges) || ranges[j].Start > last {
			break
		}
		cursor = ranges[j].End
		j++
	}
	if used != 0 {
		if i < j {
			first, last = min(first, ranges[i].Start), max(last, ranges[j-1].End)
		}
		state.Allocated[ino] = slices.Replace(ranges, i, j, quotaExtent{first, last})
	}
	return end, used, err
}

func (n *Node) freePages(first, last int64) {
	state := n.pageQuota()
	if state == nil || first >= last || len(state.Allocated[n.inode.Ino]) == 0 {
		return
	}
	var released uint64
	var keep []quotaExtent
	for _, r := range state.Allocated[n.inode.Ino] {
		if r.End <= first || r.Start >= last {
			keep = append(keep, r)
			continue
		}
		released += uint64(min(r.End, last)-max(r.Start, first)) * pageSize
		if r.Start < first {
			keep = append(keep, quotaExtent{r.Start, first})
		}
		if r.End > last {
			keep = append(keep, quotaExtent{last, r.End})
		}
	}
	if len(keep) == 0 {
		delete(state.Allocated, n.inode.Ino)
	} else {
		state.Allocated[n.inode.Ino] = keep
	}
	if state.limit != 0 {
		state.used -= released
		return
	}
	for kind, id := range [2]uint32{n.inode.UID, n.inode.GID} {
		if d := &state.Domains[kind]; d.Accounts != nil {
			d.release(id, released, 0)
		}
	}
}

func (n *Node) Preallocate(start, end int64, keep, exempt bool) error {
	n.fs.mu.Lock()
	defer n.fs.mu.Unlock()
	if err := n.writableFile(); err != nil {
		return err
	}
	if start < 0 || end <= start {
		return syscall.EINVAL
	}
	if !n.available(end) {
		return syscall.ENOSPC
	}
	if !keep && end > n.inode.Size {
		if err := n.inode.materialize(); err != nil {
			return err
		}
	}
	reserve := n.reserveGrowth
	if keep {
		reserve = n.reserve
	}
	if _, err := reserve(start, end, false, exempt); err != nil {
		return err
	}
	if n.fs.rootQuota != nil && n.isRootFile() {
		n.fs.dirty = true
	}
	if !keep && end > n.inode.Size {
		n.resize(end)
	}
	return nil
}
