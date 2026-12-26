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
	Pipe   bool
	Data   []byte
	Closed bool
}
type fileImage struct {
	Seals         uint64
	MemoryFile    bool
	PT            *terminal
	Master        bool
	Lock          uint64
	Event         *event
	Timer         *intervalTimer
	Signals       *signalFD
	Watches       map[int]watch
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
	Dirty     bool
}
type spaceImage struct {
	Reserved        []memory.Reservation
	Heap, Brk, Next uint64
	Pages           map[uint64]mapping
}
type taskImage struct {
	State   taskState
	Waiting bool
	Space   int
	FDs     map[int]int
	Clo     map[int]bool
	Process [3]int
}
type Machine struct {
	FS                    []byte
	Shared                shm.State
	Hostname              string
	MemoryMiB, CPUs, Next int
	Uptime                time.Duration
	Usage                 cpuUsage
	Tasks                 []taskImage
	Spaces                []spaceImage
	Pages                 []pageImage
	Files                 []fileImage
	Streams               []streamImage
	Disks                 []disk.State
	Devices               []string
}

func (k *Kernel) Snapshot(ctx context.Context, shared *shm.Device, keys func() ([]string, error)) (*snapshot.Image, error) {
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
	img := Machine{Next: k.next, Hostname: k.Hostname, CPUs: k.CPUs, MemoryMiB: k.MemoryMiB, Uptime: now.Sub(k.started), Devices: devices}
	img.Usage = k.usage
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
		img.Streams = append(img.Streams, streamImage{Pipe: s.pipe, Data: bytes.Clone(s.buf.Bytes()), Closed: s.closed})
		streams[s] = len(img.Streams)
		return len(img.Streams)
	}
	spaces := map[*memory.Space]int{}
	files := map[*file]int{}
	pages := map[*[4096]byte]int{}
	refs := k.FS.SharedPages()
	for _, t := range k.tasks {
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
		for fd, f := range t.fds {
			if files[f] == 0 {
				if f.sock != nil || f.dev != nil {
					return nil, fmt.Errorf("cannot save active endpoint %s on pid %d fd %d", f.name, t.ID, fd)
				}
				r := fileImage{MemoryFile: f.memoryFile, Seals: f.seals, PT: f.pt, Master: f.master, Lock: f.lock, Event: f.event, Watches: f.watches, Name: f.name, Input: streamID(f.input), Output: streamID(f.output), Flags: f.flags, Offset: f.offset, TTY: f.tty, Data: f.data}
				r.Timer, r.Signals = f.timer, f.signals
				if f.node != nil {
					r.Inode = f.node.Stat().Ino
				}
				img.Files = append(img.Files, r)
				files[f] = len(img.Files)
			}
			saved.FDs[fd] = files[f]
		}
		if t.Space != nil && spaces[t.Space] == 0 {
			s := spaceImage{Reserved: t.Reserved, Heap: t.Heap, Brk: t.Brk, Next: t.Next, Pages: map[uint64]mapping{}}
			for addr, p := range t.AllPages {
				m := mapping{Prot: p.Prot, Shared: p.Shared, Anonymous: p.Anonymous(), Dirty: p.Dirty}
				if p.Data != nil {
					if pages[p.Data] == 0 {
						item := pageImage{Ref: refs[p.Data]}
						if item.Ref.Ino == 0 {
							item.Data = p.Data[:]
						}
						img.Pages = append(img.Pages, item)
						pages[p.Data] = len(img.Pages)
					}
					m.Index = pages[p.Data]
				}
				s.Pages[addr] = m
			}
			img.Spaces = append(img.Spaces, s)
			spaces[t.Space] = len(img.Spaces)
		}
		saved.Space = spaces[t.Space]
		img.Tasks = append(img.Tasks, saved)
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
	streams := make([]*stream, len(img.Streams)+1)
	for i, r := range img.Streams {
		s := newStream()
		s.closed = r.Closed
		s.pipe = r.Pipe
		s.buf.Write(r.Data)
		streams[i+1] = s
	}
	terminals := map[int]*terminal{}
	files := make([]*file, len(img.Files)+1)
	for i, r := range img.Files {
		if uint(r.Input) >= uint(len(streams)) || uint(r.Output) >= uint(len(streams)) {
			return bad
		}
		f := &file{memoryFile: r.MemoryFile, seals: r.Seals, pt: r.PT, master: r.Master, lock: r.Lock, event: r.Event, watches: r.Watches, name: r.Name, input: streams[r.Input], output: streams[r.Output], offset: r.Offset, flags: r.Flags, tty: r.TTY, data: r.Data}
		f.timer, f.signals = r.Timer, r.Signals
		if r.Inode != 0 {
			f.node, err = k.FS.Reopen(r.Name, r.Inode, r.Flags)
			if err != nil {
				return err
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
			}
		}
		files[i+1] = f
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
	spaces := make([]*memory.Space, len(img.Spaces)+1)
	for i, s := range img.Spaces {
		m := memory.New(k.MemoryMiB)
		m.Reserved = s.Reserved
		m.Heap = s.Heap
		m.Brk = s.Brk
		m.Next = s.Next
		for addr, r := range s.Pages {
			if uint(r.Index) >= uint(len(pages)) {
				return bad
			}
			if r.Anonymous {
				if r.Shared || !m.MapAnonymous(addr, memory.PageSize, r.Prot) {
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
				}
				p.Data = data
			}
		}
		spaces[i+1] = m
	}
	k.next = img.Next
	k.started = time.Now().Add(-img.Uptime)
	if len(img.Usage.Busy) == k.CPUs {
		k.usage = img.Usage
	}
	groups := map[int]*task{}
	realTimers := map[int]*intervalTimer{}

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
		t := &task{Kernel: k, taskState: r.State, waiting: r.Waiting, Space: spaces[r.Space], ctx: k.ctx, clo: r.Clo, fds: map[int]*file{}}
		pending[t.ID] = t
		if t.RealTimer != nil {
			if timer := realTimers[t.Group]; timer != nil {
				t.RealTimer = timer
			} else {
				realTimers[t.Group] = t.RealTimer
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
		if !k.Interpret && !t.Exited {
			t.engine, err = k.translations.Engine()
			if err != nil {
				return err
			}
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
