package linux

import (
	"slices"
	"time"

	"github.com/ClarkQAQ/podkit/internal/memory"
)

// A submitted operation retains its open file description even if its numeric
// fd is closed or reused. ID is the file index used by a machine snapshot.
type ioRef struct {
	ID int
	f  *file
}

func (r *ioRef) hold(f *file) {
	r.f = f
	if f != nil {
		f.refs++
	}
}

func (r *ioRef) drop() {
	if r.f != nil {
		releaseRights([]*file{r.f})
		r.f = nil
	}
}

func (r *ioRef) notify() {
	if r.f != nil && r.f.event != nil && r.f.event.Value != ^uint64(0) {
		r.f.signalEvent(1)
	}
}

// Use io_uring operation numbers internally for both Linux AIO interfaces.
const (
	opNop     = 0
	opReadv   = 1
	opWritev  = 2
	opSync    = 3
	opPoll    = 6
	opTimeout = 11
	opRead    = 22
	opWrite   = 23
)

type asyncRequest struct {
	Op                               byte
	Owner                            int
	File, Event                      ioRef
	Data, Object, Addr, Size, Offset uint64
	Flags                            uint32
	Deadline                         time.Duration
}

func (r *asyncRequest) release() {
	r.File.drop()
	r.Event.drop()
}

func (t *task) runAsync(r *asyncRequest) (int64, bool) {
	f := r.File.f
	if f == nil && r.Op != opNop && r.Op != opTimeout {
		return -9, true
	}
	switch r.Op {
	case opNop:
		return 0, true
	case opTimeout:
		return -62, time.Since(t.started) >= r.Deadline
	case opPoll:
		active := t.readyFile(f, uint16(r.Flags))
		return int64(active), active != 0
	case opSync:
		if f.disk != nil {
			return errno(t.syncDisk(f)), true
		}
		if f.node != nil {
			return errno(f.node.Sync()), true
		}
		return -22, true
	case opRead, opWrite, opReadv, opWritev:
	default:
		return -95, true
	}
	if r.Flags & ^uint32(0xf) != 0 {
		return -95, true
	}
	vector := r.Op == opReadv || r.Op == opWritev
	write := r.Op == opWrite || r.Op == opWritev
	num := uint64(63)
	if write {
		num++
	}
	if vector {
		num += 2
	}
	if r.Offset != ^uint64(0) && (r.Offset != 0 || f.node != nil && f.namedPipe() == nil || f.disk != nil) {
		num += 4
	}
	// The scheduler serializes these attempts. Force one nonblocking I/O
	// attempt without changing the waiting syscall's deadline or retry state.
	flags, waiting, until := f.flags, t.waiting, t.Until
	f.flags |= nonblock
	t.waiting, t.Until = false, time.Time{}
	result := t.transfer(num, f, r.Addr, r.Size, r.Offset)
	blocked := t.waiting || result == -11
	f.flags, t.waiting, t.Until = flags, waiting, until
	if blocked {
		return -11, r.Flags&8 != 0 || flags&nonblock != 0 && f.sock == nil
	}
	return result, true
}

type aioContext struct {
	Entries, Requested uint32
	Pending            []asyncRequest
}

func (t *task) setupAIO(count, ptr uint64) int64 {
	var value [8]byte
	if !t.Read(ptr, value[:]) {
		return -14
	}
	requested := uint32(count)
	// ioctx_alloc doubles capacity for per-CPU credits before checking the limit.
	entries := 2 * max(requested, uint32(t.CPUs)*4)
	if requested == 0 || le.Uint64(value[:]) != 0 || entries > 0x10000000/32 {
		return -22
	}
	total := uint64(requested)
	for _, contexts := range t.aio {
		for _, ctx := range contexts {
			total += uint64(ctx.Requested)
		}
	}
	if total > 65536 {
		return -11
	}
	if !t.writable(ptr, 8) {
		return -14
	}
	size := memory.Up(32 + uint64(entries+2)*32)
	base := t.Alloc(size)
	if base == 0 || !t.Map(base, size, 3, true) {
		return -12
	}
	if t.aio == nil {
		t.aio = make(map[*memory.Space]map[uint64]*aioContext)
	}
	if t.aio[t.Space] == nil {
		t.aio[t.Space] = make(map[uint64]*aioContext)
	}
	nr := uint32((size - 32) / 32)
	t.aio[t.Space][base] = &aioContext{Entries: nr, Requested: requested}
	// libaio also reads the completion ring directly from this mapping.
	t.words(base, uint64(nr)<<32|uint64(uint32(base>>12)), 0, 1<<32|0xa10a10a1, 32<<32)
	return t.words(ptr, base)
}

func (t *task) pendingAIO() bool {
	for _, ctx := range t.aio[t.Space] {
		if len(ctx.Pending) != 0 {
			return true
		}
	}
	return false
}

func (t *task) releaseAIO(s *memory.Space) {
	for _, ctx := range t.aio[s] {
		for i := range ctx.Pending {
			ctx.Pending[i].release()
		}
	}
	delete(t.aio, s)
}

func (ctx *aioContext) positions(t *task, base uint64) (head, tail, ready uint32) {
	v := t.Uint64(base + 8)
	head, tail = uint32(v)%ctx.Entries, uint32(v>>32)%ctx.Entries
	return head, tail, (tail + ctx.Entries - head) % ctx.Entries
}

func (ctx *aioContext) complete(t *task, base uint64, r *asyncRequest, res int64) {
	_, tail, _ := ctx.positions(t, base)
	t.words(base+32+uint64(tail)*32, r.Data, r.Object, uint64(res), 0)
	t.Put32(base+12, (tail+1)%ctx.Entries)
	r.Event.notify()
	r.release()
}

func (ctx *aioContext) advance(t *task, base uint64) {
	keep := ctx.Pending[:0]
	for i := range ctx.Pending {
		r := &ctx.Pending[i]
		if res, done := t.runAsync(r); done {
			ctx.complete(t, base, r, res)
		} else {
			keep = append(keep, *r)
		}
	}
	ctx.Pending = keep
}

func (ctx *aioContext) submit(t *task, base, ptr uint64) int64 {
	var b [64]byte
	if !t.Read(ptr, b[:]) {
		return -14
	}
	flags := le.Uint32(b[56:])
	if le.Uint64(b[48:]) != 0 || flags & ^uint32(3) != 0 {
		return -22
	}
	f := t.fds[int(le.Uint32(b[20:]))]
	if f == nil {
		return -9
	}
	if f.ring != nil {
		return -22
	}
	r := asyncRequest{Object: ptr, Data: le.Uint64(b[:]), Addr: le.Uint64(b[24:]), Size: le.Uint64(b[32:]), Offset: le.Uint64(b[40:]), Flags: le.Uint32(b[12:])}
	switch le.Uint16(b[16:]) {
	case 0:
		r.Op = opRead
	case 1:
		r.Op = opWrite
	case 2, 3:
		r.Op = opSync
	case 5:
		if r.Addr > 0xffff || r.Size != 0 || r.Offset != 0 || r.Flags != 0 {
			return -22
		}
		r.Op, r.Flags = opPoll, uint32(r.Addr)
	case 7:
		r.Op = opReadv
	case 8:
		r.Op = opWritev
	default:
		return -22
	}
	if int64(r.Offset) < 0 || int64(r.Size) < 0 {
		return -22
	}
	if !t.Put32(ptr+8, 0) {
		return -14
	}
	if flags&1 != 0 {
		event := t.fds[int(le.Uint32(b[60:]))]
		if event == nil {
			return -9
		}
		if event.event == nil {
			return -22
		}
		r.Event.hold(event)
	}
	r.File.hold(f)
	if res, done := t.runAsync(&r); done {
		ctx.complete(t, base, &r, res)
	} else {
		ctx.Pending = append(ctx.Pending, r)
	}
	return 0
}

func (t *task) aioCall(num, base, b, c, d, e, g uint64) int64 {
	if num == 0 {
		return t.setupAIO(base, b)
	}
	if num == 3 {
		var key [4]byte
		if b+8 < b || !t.Read(b+8, key[:]) {
			return -14
		}
		if le.Uint32(key[:]) != 0 {
			return -22
		}
	}
	ctx := t.aio[t.Space][base]
	if ctx == nil {
		return -22
	}
	if num == 1 {
		for i := range ctx.Pending {
			ctx.Pending[i].release()
		}
		delete(t.aio[t.Space], base)
		t.Unmap(base, 32+uint64(ctx.Entries)*32)
		return 0
	}
	if !t.writable(base, 32+uint64(ctx.Entries)*32) {
		return -14
	}
	ctx.advance(t, base)
	head, _, ready := ctx.positions(t, base)
	switch num {
	case 2: // io_submit
		if int64(b) < 0 {
			return -22
		}
		free := int(ctx.Entries) - 1 - int(ready) - len(ctx.Pending)
		for i := uint64(0); i < b; i++ {
			err := int64(-11)
			if int(i) < free {
				err = ctx.submit(t, base, t.Uint64(c+i*8))
			}
			if err != 0 {
				if i > 0 {
					return int64(i)
				}
				return err
			}
		}
		return int64(b)
	case 3: // io_cancel reports completion through the normal event queue.
		for i, r := range ctx.Pending {
			if r.Object == b {
				result := int64(-125)
				if r.Op == opPoll {
					result = 0 // A cancelled IOCB_CMD_POLL completes with an empty readiness mask.
				}
				ctx.complete(t, base, &r, result)
				ctx.Pending = slices.Delete(ctx.Pending, i, i+1)
				return -115
			}
		}
		return -22
	}
	if b > c || int64(c) < 0 {
		return -22
	}
	if num == 292 && g != 0 {
		var arg [16]byte
		if !t.Read(g, arg[:]) {
			return -14
		}
		if le.Uint64(arg[:]) != 0 && le.Uint64(arg[8:]) != 8 {
			return -22
		}
	}
	var wait time.Duration
	if e != 0 {
		var err int64
		wait, err = t.readTimespec(e)
		if err != 0 {
			return err
		}
	}
	if uint64(ready) < b && (e == 0 || !t.timeout(wait)) {
		return t.block()
	}
	t.Until = time.Time{}
	n := min(c, uint64(ready))
	if n > 0 && !t.writable(d, n*32) {
		return -14
	}
	var entry [32]byte
	for i := range n {
		if !t.Read(base+32+uint64(head)*32, entry[:]) || !t.Write(d+32*i, entry[:]) {
			return -14
		}
		head = (head + 1) % ctx.Entries
	}
	t.Put32(base+8, head)
	return int64(n)
}

func requestRefs(pending []asyncRequest) []*ioRef {
	var refs []*ioRef
	for i := range pending {
		refs = append(refs, &pending[i].File, &pending[i].Event)
	}
	return refs
}

func (r *ioRing) refs() []*ioRef {
	refs := append(requestRefs(r.Pending), &r.Event)
	for i := range r.Files {
		refs = append(refs, &r.Files[i])
	}
	return refs
}
