package linux

import (
	"bytes"
	"context"
	"encoding/gob"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/ClarkQAQ/podkit/guest/shm"
	"github.com/ClarkQAQ/podkit/internal/memory"
	"github.com/ClarkQAQ/podkit/internal/vfs"
	"github.com/ClarkQAQ/podkit/storage/disk"
	"github.com/ClarkQAQ/podkit/storage/snapshot"
)

type streamImage struct {
	FIFO     *fifo
	Pipe     bool
	Capacity int
	Data     []byte
	Closed   bool
}
type fileImage struct {
	BPF           *bpfMap
	Ruleset       *landlockRuleset
	Denied        uint64
	Listener      uint64
	Perf          *perfEvent
	MntNS         uint64
	NS            namespace
	Hungup        bool
	Mount         *mountContext
	Ring          *ioRing
	MQ            int
	Notify        *inotify
	NoNotify      bool
	FIFOGen       uint64
	OFD           int
	PIDFD         int
	Seals         uint64
	MemoryFile    bool
	PT            *terminal
	Master        bool
	Lock          uint64
	Event         *event
	Timer         *intervalTimer
	Signals       *signalFD
	Watches       map[int]watch // Legacy snapshots stored only the fd number.
	Epoll         map[[2]int]watch
	Name          string
	Inode         uint64
	Input, Output int
	Offset        int64
	Flags         int
	TTY           bool
	Data          []byte
}
type pageImage struct {
	Data []byte
	Ref  vfs.PageRef
}
type mapping struct {
	Index     int
	Prot      uint8
	Shared    bool
	Anonymous bool
	NoReserve bool
	Dirty     bool
}
type sharedOffsetImage struct{ File, Index int }

type spaceImage struct {
	Barriers             uint32
	Keys                 uint16
	ExecuteKey           int8
	ProtectionKeys       map[uint64]uint8
	Guards               map[uint64]uint8
	DontFork, WipeOnFork []memory.AdviceRange
	SharedAnon           map[uint64]sharedOffsetImage
	Memfd                map[uint64]memory.MemfdPage
	Sealed               [][2]uint64
	AIO                  map[uint64]*aioContext
	Segments             map[uint64]int
	Locked               map[uint64]bool
	LockFuture           uint8
	NUMA                 map[uint64]uint32
	Reserved             []memory.Reservation
	Heap, Brk, Next      uint64
	Pages                map[uint64]mapping
}
type taskImage struct {
	Opening int
	State   taskState
	Waiting bool
	Space   int
	FDs     map[int]int
	Clo     map[int]bool
	Process [3]int
}
type Machine struct {
	CADDisabled           bool
	SharedFiles           [][]int
	BPFID                 uint32
	Platform              string
	FilterID              uint64
	PerfID                uint64
	PerfActive            []int
	AccountingNS          uint64
	NSSeq                 uint64
	UTS                   map[uint64]utsName
	ClockAdjustment       clockAdjustment
	AccountingPath        string
	AccountingInode       uint64
	Keys                  keyStore
	IPC                   sysvIPC
	SegmentPages          map[int][]int
	Queues                map[int]*messageQueue
	QueueID               int
	Locks                 lockTable
	WallOffset            int64
	Domain                string
	FS                    []byte
	Shared                shm.State
	Hostname              string
	MemoryMiB, CPUs, Next int
	Uptime                time.Duration
	Usage                 cpuUsage
	DiskUsage             []diskUsage
	Log                   guestLog
	Tasks                 []taskImage
	Spaces                []spaceImage
	Pages                 []pageImage
	Files                 []fileImage
	Streams               []streamImage
	Disks                 []disk.State
	Devices               []string
}

func (k *Kernel) Snapshot(ctx context.Context, shared *shm.Device, keys func() ([]string, error)) (*snapshot.Image, error) {
	// Acquiring mu joins the entire current CPU round. Keep it until
	// encoding finishes: the image borrows page data and task state.
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := k.ctx.Err(); err != nil {
		return nil, err
	}
	devices, keyErr := keys()
	if keyErr != nil {
		return nil, keyErr
	}
	now := time.Now()
	img := Machine{Platform: k.Platform, Next: k.next, Hostname: k.Hostname, CPUs: k.CPUs, MemoryMiB: k.MemoryMiB, Uptime: now.Sub(k.started), Devices: devices}
	img.Usage = k.usage
	img.DiskUsage, img.Log = k.diskUsage, k.log
	img.CADDisabled = k.cadDisabled
	img.ClockAdjustment = k.adjust
	img.FilterID = k.filterID
	img.PerfID, img.PerfActive = k.perfID, k.perfActive
	img.BPFID = k.bpfID
	if k.accounting != nil {
		img.AccountingNS = k.accounting.MountNamespace()
		img.AccountingPath = k.accounting.Path()
		img.AccountingInode = k.accounting.Stat().Ino
	}
	img.Keys = k.keys
	img.Queues, img.QueueID = k.queues, k.queueID
	img.NSSeq = k.nsSeq
	img.UTS = k.uts
	img.WallOffset, img.Domain = k.wallOffset, k.domain
	streams := map[*stream]int{}
	streamID := func(s *stream) int {
		if s == nil {
			return 0
		}
		if id := streams[s]; id != 0 {
			return id
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		img.Streams = append(img.Streams, streamImage{Pipe: s.pipe, Capacity: s.capacity, Data: bytes.Clone(s.buf.Bytes()), Closed: s.closed, FIFO: s.fifo})
		streams[s] = len(img.Streams)
		return len(img.Streams)
	}
	spaces := map[*memory.Space]int{}
	img.Locks = k.locks
	files := map[*file]int{}
	pages := map[*[4096]byte]int{}
	img.IPC = k.ipc
	for id, obj := range k.ipc.Objects {
		if len(obj.pages) == 0 {
			continue
		}
		if img.SegmentPages == nil {
			img.SegmentPages = make(map[int][]int)
		}
		for _, page := range obj.pages {
			img.Pages = append(img.Pages, pageImage{Data: page[:]})
			pages[page] = len(img.Pages)
			img.SegmentPages[id] = append(img.SegmentPages[id], len(img.Pages))
		}
	}
	refs := k.FS.SharedPages()
	sharedFiles := map[*memory.SharedFile]int{}
	savePage := func(data *[memory.PageSize]byte) int {
		if data == nil {
			return 0
		}
		if index := pages[data]; index != 0 {
			return index
		}
		item := pageImage{Ref: refs[data]}
		if item.Ref.Ino == 0 {
			item.Data = data[:]
		}
		img.Pages = append(img.Pages, item)
		pages[data] = len(img.Pages)
		return len(img.Pages)
	}
	for _, t := range k.tasks {
		if t.Space != nil && (t.HasSecrets() || len(t.Traps) != 0) {
			return nil, fmt.Errorf("cannot save secret or userfault-managed mappings on pid %d", t.ID)
		}
		if t.stopHost != nil {
			return nil, errors.New("host command in progress")
		}
		saved := taskImage{State: t.taskState, Waiting: t.waiting, Clo: t.clo, FDs: map[int]int{}}
		if !t.DetachUntil.IsZero() {
			saved.State.DetachUntil = time.Unix(0, int64(t.DetachUntil.Sub(now)))
		}
		if !t.Until.IsZero() {
			saved.State.Until = time.Unix(0, int64(t.Until.Sub(now)))
		}
		if p := t.proc; p != nil {
			saved.Process = [3]int{streamID(p.Stdin.(*stream)), streamID(p.Stdout.(*stream)), streamID(p.Stderr.(*stream))}
		}
		saveFile := func(f *file) int {
			if id := files[f]; id != 0 {
				return id
			}
			r := fileImage{MemoryFile: f.memfd != nil, Seals: f.seals(), PT: f.pt, Master: f.master, Lock: f.lock, Event: f.event, Name: f.name, Input: streamID(f.input), Output: streamID(f.output), Flags: f.flags, Offset: f.offset, TTY: f.tty, Data: f.data}
			r.NS = f.ns
			r.Ruleset, r.Denied = f.ruleset, f.denied
			r.Timer, r.Signals = f.timer, f.signals
			r.Hungup = f.hungup
			r.Listener = f.listener
			r.Perf = f.perf
			r.BPF = f.bpf
			r.Ring = f.ring
			r.PIDFD, r.Notify = f.pidfd, f.notify
			r.NoNotify = f.noNotify
			if f.mq != nil {
				r.MQ = f.mq.ID
			}
			if f.node != nil {
				r.MntNS = f.node.MountNamespace()
				info := f.node.Stat()
				r.Inode = info.Ino
				if info.Mode&vfs.TypeMask == vfs.Directory {
					r.Name = f.node.Path()
				}
			}
			r.FIFOGen, r.OFD = f.fifoGen, f.ofd
			r.Mount = f.mount
			img.Files = append(img.Files, r)
			files[f] = len(img.Files)
			return files[f]
		}
		saveRefs := func(refs []*ioRef) error {
			for _, ref := range refs {
				ref.ID = 0
				if f := ref.f; f != nil {
					if f.secret != nil || f.uffd != nil || f.sock != nil || f.dev != nil {
						return fmt.Errorf("cannot save active async endpoint %s on pid %d", f.name, t.ID)
					}
					ref.ID = saveFile(f)
				}
			}
			return nil
		}
		for fd, f := range t.fds {
			if f.secret != nil || f.uffd != nil || f.sock != nil || f.dev != nil {
				return nil, fmt.Errorf("cannot save active endpoint %s on pid %d fd %d", f.name, t.ID, fd)
			}
			saved.FDs[fd] = saveFile(f)
			if f.ring != nil {
				if err := saveRefs(f.ring.refs()); err != nil {
					return nil, err
				}
			}
		}
		if t.opening != nil {
			saved.Opening = saveFile(t.opening)
		}
		if t.Space != nil && spaces[t.Space] == 0 {
			s := spaceImage{Reserved: t.Unpopulated(), Heap: t.Heap, Brk: t.Brk, Next: t.Next, Pages: map[uint64]mapping{}}
			s.Sealed = t.Sealed
			s.Memfd = t.Memfd
			s.AIO = k.aio[t.Space]
			for _, ctx := range s.AIO {
				if err := saveRefs(requestRefs(ctx.Pending)); err != nil {
					return nil, err
				}
			}
			s.Keys = t.Keys
			s.ExecuteKey = t.ExecuteKey
			s.ProtectionKeys = t.ProtectionKeys
			s.Guards, s.DontFork, s.WipeOnFork = t.Guards, t.DontFork, t.WipeOnFork
			s.Barriers = t.Barriers
			if len(t.SharedAnon) != 0 {
				s.SharedAnon = make(map[uint64]sharedOffsetImage, len(t.SharedAnon))
				for a, ref := range t.SharedAnon {
					id, ok := sharedFiles[ref.File]
					if !ok {
						id = len(img.SharedFiles)
						sharedFiles[ref.File] = id
						indices := make([]int, len(ref.File.Pages))
						for i, p := range ref.File.Pages {
							indices[i] = savePage(p.Data)
						}
						img.SharedFiles = append(img.SharedFiles, indices)
					}
					s.SharedAnon[a] = sharedOffsetImage{id, ref.Index}
				}
			}
			s.Locked, s.LockFuture, s.NUMA = t.Locked, t.LockFuture, t.NUMA
			s.Segments = k.ipc.attached[t.Space]
			for addr, p := range t.AllPages {
				m := mapping{Prot: p.Prot, Shared: p.Shared, Anonymous: p.Anonymous(), Dirty: p.Dirty}
				m.NoReserve = p.NoReserve()
				m.Index = savePage(p.Data)
				s.Pages[addr] = m
			}
			img.Spaces = append(img.Spaces, s)
			spaces[t.Space] = len(img.Spaces)
		}
		saved.Space = spaces[t.Space]
		img.Tasks = append(img.Tasks, saved)
	}
	for f, id := range files {
		if f.watches != nil {
			watches := make(map[[2]int]watch, len(f.watches))
			for key, w := range f.watches {
				watches[[2]int{key.fd, files[key.f]}] = *w
			}
			img.Files[id-1].Epoll = watches
		}
	}
	for _, d := range k.Disks {
		sd, ok := d.(disk.SnapshotDevice)
		if !ok {
			return nil, errors.New("disk cannot capture generation")
		}
		state, err := sd.SnapshotSeal()
		if err != nil {
			return nil, err
		}
		img.Disks = append(img.Disks, state)
	}
	var err error
	img.Shared, err = shared.Snapshot()
	if err != nil {
		return nil, err
	}
	img.FS, err = k.FS.Snapshot()
	if err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	return snapshot.Save(func(w io.Writer) error { return gob.NewEncoder(w).Encode(&img) })
}
func ReadImage(img *snapshot.Image, disks []disk.Device, devices []string) (*Machine, error) {
	var s Machine
	if err := gob.NewDecoder(img.Reader()).Decode(&s); err != nil {
		return nil, err
	}
	if !slices.Equal(s.Devices, devices) || len(s.Disks) != len(disks) {
		return nil, errors.New("snapshot device configuration mismatch")
	}
	for i, d := range disks {
		sd, ok := d.(disk.SnapshotDevice)
		if !ok {
			return nil, errors.New("disk cannot report generation")
		}
		state, err := sd.SnapshotState()
		if err != nil {
			return nil, err
		}
		if state != s.Disks[i] {
			return nil, errors.New("disk changed since snapshot")
		}
	}
	return &s, nil
}

func (k *Kernel) Restore(img *Machine) (err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	bad := errors.New("invalid machine snapshot")
	if k.Platform != img.Platform {
		return errors.New("snapshot platform mismatch")
	}
	k.queues, k.queueID = img.Queues, img.QueueID
	k.locks = img.Locks
	streams := make([]*stream, len(img.Streams)+1)
	for i, r := range img.Streams {
		s := newStream()
		s.closed = r.Closed
		s.pipe = r.Pipe
		if r.Pipe {
			if r.Capacity < len(r.Data) || r.Capacity < 4096 || r.Capacity > 1<<20 || r.Capacity&(r.Capacity-1) != 0 {
				return bad
			}
			s.capacity = r.Capacity
		}
		if r.FIFO != nil {
			s.fifo = r.FIFO
			k.registerFIFO(s)
		}
		s.buf.Write(r.Data)
		streams[i+1] = s
	}
	terminals := map[int]*terminal{}
	files := make([]*file, len(img.Files)+1)
	memfds := make(map[uint64]*uint64)
	for i, r := range img.Files {
		if uint(r.Input) >= uint(len(streams)) || uint(r.Output) >= uint(len(streams)) {
			return bad
		}
		f := &file{pt: r.PT, master: r.Master, lock: r.Lock, event: r.Event, name: r.Name, input: streams[r.Input], output: streams[r.Output], offset: r.Offset, flags: r.Flags, tty: r.TTY, data: r.Data}
		if r.Watches != nil || r.Epoll != nil {
			f.watches = make(map[watchKey]*watch)
		}
		f.ns = r.NS
		f.ruleset, f.denied = r.Ruleset, r.Denied
		f.timer, f.signals = r.Timer, r.Signals
		f.hungup = r.Hungup
		f.bpf = r.BPF
		if r.Listener != 0 {
			f.listener = r.Listener
			k.registerListener(f)
		}
		if r.Perf != nil {
			f.perf = r.Perf
			k.registerPerf(f.perf)
		}
		f.ring = r.Ring
		f.fifoGen, f.ofd = r.FIFOGen, r.OFD
		if f.lock != 0 || f.ofd != 0 {
			if r.Inode == 0 {
				return bad
			}
			k.locks.trackLocks(f, r.Inode)
		}
		f.mount = r.Mount
		f.pidfd, f.notify = r.PIDFD, r.Notify
		f.noNotify = r.NoNotify
		f.mq = k.queues[r.MQ]
		if f.notify != nil {
			k.registerNotify(f)
		}
		if r.Inode != 0 {
			fs := k.FS.View(r.MntNS)
			if fs == nil {
				return bad
			}
			f.node, err = fs.Reopen(r.Name, r.Inode, r.Flags)
			if err != nil {
				return err
			}
			if f.node.IsDir() {
				f.name = f.node.Path()
			}
			if r.MemoryFile {
				if memfds[r.Inode] == nil {
					memfds[r.Inode] = new(r.Seals)
				}
				f.memfd = memfds[r.Inode]
			}
			if len(r.Name) == 8 && r.Name[:7] == "/dev/vd" && int(r.Name[7]-'a') < len(k.Disks) {
				f.disk = k.Disks[r.Name[7]-'a']
			}
		}
		if f.pt != nil {
			if pt := terminals[f.pt.ID]; pt != nil {
				f.pt = pt
			} else {
				terminals[f.pt.ID] = f.pt
			}
			if f.master {
				k.ptys[-f.pt.ID-1] = f
			} else {
				f.pt.slaves++
			}
		}
		files[i+1] = f
	}
	restoreRefs := func(refs []*ioRef) bool {
		for _, ref := range refs {
			if uint(ref.ID) >= uint(len(files)) {
				return false
			}
			ref.hold(files[ref.ID])
		}
		return true
	}
	for i, r := range img.Files {
		ep := files[i+1]
		if r.Ring != nil {
			if ep.node == nil || r.Ring.SQ == 0 || r.Ring.CQ == 0 || !restoreRefs(r.Ring.refs()) {
				return bad
			}
			r.Ring.k = k
			if len(r.Ring.Pending) > 0 {
				k.scheduleRing(ep)
			}
		}
		for key, w := range r.Epoll {
			fd, id := key[0], key[1]
			if id <= 0 || id >= len(files) || ep.watchLoop(files[id], 1) {
				return bad
			}
			ep.setWatch(fd, files[id], &w)
		}
	}
	pages := make([]*[4096]byte, len(img.Pages)+1)
	for i, p := range img.Pages {
		if p.Ref.Ino != 0 {
			pages[i+1], err = k.FS.RestorePage(p.Ref)
			if err != nil {
				return err
			}
		} else if len(p.Data) == 4096 {
			pages[i+1] = (*[4096]byte)(p.Data)
		} else {
			return bad
		}
	}
	k.ipc = img.IPC
	for id, indices := range img.SegmentPages {
		obj := k.ipc.Objects[id]
		if obj == nil || obj.Kind != ipcSHM || uint64(len(indices)) != memory.Up(obj.Size)/memory.PageSize {
			return bad
		}
		for _, index := range indices {
			if index <= 0 || index >= len(pages) {
				return bad
			}
			obj.pages = append(obj.pages, pages[index])
		}
	}
	sharedFiles := make([]*memory.SharedFile, len(img.SharedFiles))
	for i, indices := range img.SharedFiles {
		file := &memory.SharedFile{Pages: make([]*memory.Page, len(indices))}
		for j, index := range indices {
			if index < 0 || index >= len(pages) {
				return bad
			}
			file.Pages[j] = &memory.Page{Shared: true, Data: pages[index]}
		}
		sharedFiles[i] = file
	}
	spaces := make([]*memory.Space, len(img.Spaces)+1)
	for i, s := range img.Spaces {
		m := memory.New(k.MemoryMiB)
		if len(s.AIO) > 0 {
			if k.aio == nil {
				k.aio = make(map[*memory.Space]map[uint64]*aioContext)
			}
			for _, ctx := range s.AIO {
				if ctx.Entries == 0 || !restoreRefs(requestRefs(ctx.Pending)) {
					return bad
				}
			}
			k.aio[m] = s.AIO
		}
		if len(s.Segments) != 0 {
			for _, id := range s.Segments {
				if obj := k.ipc.Objects[id]; obj == nil || obj.Kind != ipcSHM {
					return bad
				}
			}
			k.ipc.setAttachments(m, s.Segments)
		}
		// The snapshot stores holes and populated pages separately. Restore
		// the full sparse ranges in one batch before installing the pages.
		ranges := slices.Clone(s.Reserved)
		for addr, r := range s.Pages {
			if r.Anonymous && r.NoReserve {
				ranges = append(ranges, memory.Reservation{Start: addr, End: addr + memory.PageSize, Prot: r.Prot, NoReserve: true})
			}
		}
		m.RestoreReservations(ranges)
		m.Heap = s.Heap
		m.Brk = s.Brk
		m.Next = s.Next
		for addr, r := range s.Pages {
			if uint(r.Index) >= uint(len(pages)) {
				return bad
			}
			if r.Anonymous {
				if r.Shared || !m.MapAnonymousPage(addr, r.Prot, r.NoReserve) {
					return bad
				}
			} else if !m.Map(addr, memory.PageSize, r.Prot, r.Shared) {
				return bad
			}
			p := m.PageAt(addr)
			p.Dirty = r.Dirty
			if r.Index != 0 {
				data := pages[r.Index]
				if !r.Shared {
					copyPage := *data
					data = &copyPage
				} else if ref := img.Pages[r.Index-1].Ref; ref.Ino != 0 {
					if mapping := k.FS.HoldMapping(ref.Ino, ref.Offset, 1); mapping != nil {
						m.BindFile(addr, mapping, ref.Offset)
					}
				}
				p.Data = data
			}
		}
		m.Keys = s.Keys
		m.ExecuteKey = s.ExecuteKey
		m.ReadExec = k.Platform == "linux/amd64"
		m.ProtectionKeys = s.ProtectionKeys
		m.Guards, m.DontFork, m.WipeOnFork = s.Guards, s.DontFork, s.WipeOnFork
		m.CoalesceSparse()
		m.Barriers = s.Barriers
		if len(s.SharedAnon) != 0 {
			m.SharedAnon = make(map[uint64]memory.SharedOffset, len(s.SharedAnon))
			for a, ref := range s.SharedAnon {
				p := m.PageAt(a)
				if a&memory.Mask != 0 || p == nil || !p.Shared || ref.File < 0 || ref.File >= len(sharedFiles) {
					return bad
				}
				file := sharedFiles[ref.File]
				if ref.Index < 0 || ref.Index >= len(file.Pages) || p.Data != file.Pages[ref.Index].Data {
					return bad
				}
				if p.Data == nil {
					file.Pages[ref.Index] = p
				}
				m.SharedAnon[a] = memory.SharedOffset{File: file, Index: ref.Index}
			}
		}
		m.Locked, m.LockFuture, m.NUMA = s.Locked, s.LockFuture, s.NUMA
		m.Sealed = s.Sealed
		m.Memfd = s.Memfd
		spaces[i+1] = m
	}
	k.nsSeq = img.NSSeq
	k.next = img.Next
	k.cadDisabled = img.CADDisabled
	k.adjust = img.ClockAdjustment
	k.filterID = img.FilterID
	k.perfID = max(k.perfID, img.PerfID)
	k.bpfID = max(k.bpfID, img.BPFID)
	if len(img.PerfActive) == k.CPUs {
		k.perfActive = img.PerfActive
	}
	if img.AccountingInode != 0 {
		fs := k.FS.View(img.AccountingNS)
		if fs == nil {
			return bad
		}
		k.accounting, err = fs.Reopen(img.AccountingPath, img.AccountingInode, acctOpenFlags)
		if err != nil {
			return err
		}
	}
	k.keys = img.Keys
	k.uts = img.UTS
	k.wallOffset, k.domain = img.WallOffset, img.Domain
	k.started = time.Now().Add(-img.Uptime)
	k.syncQuotaClock()
	if len(img.Usage.Busy) == k.CPUs {
		k.usage = img.Usage
	}
	k.diskUsage, k.log = img.DiskUsage, img.Log
	groups := map[int]*task{}
	limits := map[int]map[uint64][2]uint64{}
	timers := map[int]*processTimers{}

	pending := map[int]*task{}
	defer func() {
		if err != nil {
			for _, t := range pending {
				if t.engine != nil {
					t.engine.Close()
				}
			}
		}
	}()
	for _, r := range img.Tasks {
		if uint(r.Space) >= uint(len(spaces)) || r.Space == 0 && !r.State.Exited || pending[r.State.ID] != nil {
			return bad
		}
		if len(r.State.Landlock) > llMaxLayers {
			return bad
		}
		if !r.State.Exited && (r.State.X86 != nil) != (k.Platform == "linux/amd64") {
			return bad
		}
		t := &task{Kernel: k, taskState: r.State, waiting: r.Waiting, Space: spaces[r.Space], ctx: k.ctx, clo: r.Clo, fds: map[int]*file{}}
		if t.Exited {
			t.MntNS, t.UTS = 0, 0
		} else if t.fs() == nil {
			return bad
		}
		pending[t.ID] = t
		if t.Limits != nil {
			if limits[t.Group] == nil {
				limits[t.Group] = t.Limits
			}
			t.Limits = limits[t.Group]
		}
		if r.Opening != 0 {
			if uint(r.Opening) >= uint(len(files)) || files[r.Opening].namedPipe() == nil {
				return bad
			}
			t.opening = files[r.Opening]
		}
		if t.Timers != nil {
			if group := timers[t.Group]; group != nil {
				t.Timers = group
			} else {
				timers[t.Group] = t.Timers
			}
		}
		if t.clo == nil {
			t.clo = map[int]bool{}
		}
		if !t.DetachUntil.IsZero() {
			t.DetachUntil = time.Now().Add(time.Duration(t.DetachUntil.UnixNano()))
		}
		if !t.Until.IsZero() {
			t.Until = time.Now().Add(time.Duration(t.Until.UnixNano()))
		}
		if group := groups[t.FileGroup]; group != nil {
			t.fds = group.fds
			t.clo = group.clo
		} else {
			if t.FileGroup != 0 && !t.Exited {
				groups[t.FileGroup] = t
			}
			for fd, id := range r.FDs {
				if id <= 0 || id >= len(files) {
					return bad
				}
				t.fds[fd] = files[id]
				files[id].refs++
			}
			for _, id := range r.FDs {
				ep := files[id]
				for fd, w := range img.Files[id-1].Watches {
					if f := t.fds[fd]; f != nil && !ep.watchLoop(f, 1) {
						if w.Events&(1<<31) == 0 {
							w.Last = 0
						}
						ep.setWatch(fd, f, &w)
					}
				}
			}
		}
		if r.Process[0] != 0 {
			for _, id := range r.Process {
				if id <= 0 || id >= len(streams) {
					return bad
				}
			}
			t.proc = &Process{Stdin: streams[r.Process[0]], Stdout: streams[r.Process[1]], Stderr: streams[r.Process[2]], PID: uint32(t.ID), SessionID: t.Cmd.DetachID, kernel: k, done: make(chan struct{})}
		}
		if term := t.Terminal; term != nil {
			if prev := terminals[term.ID]; prev != nil {
				t.Terminal = prev
			} else {
				terminals[term.ID] = term
			}
			t.connectTerminal()
		}
		if !k.Interpret && !t.Exited && k.Platform != "linux/amd64" {
			t.engine, err = k.translations.Engine()
			if err != nil {
				return err
			}
		}
	}
	k.FS.ReleaseRootOrphans()
	if k.ResidentMemoryBytes != 0 {
		for _, t := range pending {
			k.tasks[t.ID] = t
			if t.Space != nil {
				t.Space.Admit = k.admitPages
			}
		}
		k.pageBound = k.residentCount(residentScan{})
		if k.pageBound > k.ResidentMemoryBytes/memory.PageSize {
			return ErrMemoryLimit
		}
	}
	for _, t := range pending {
		if t.Exited {
			k.tasks[t.ID] = t
		} else {
			k.start(t)
		}
	}
	return nil
}
