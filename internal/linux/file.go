package linux

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ClarkQAQ/podkit/device"
	"github.com/ClarkQAQ/podkit/guest/hostcmd"
	"github.com/ClarkQAQ/podkit/internal/memory"
	"github.com/ClarkQAQ/podkit/internal/vfs"
	"github.com/ClarkQAQ/podkit/storage/disk"
)

var le = binary.LittleEndian

func errno(e error) int64 {
	if e == nil || e == io.EOF {
		return 0
	}
	for _, item := range []struct {
		e error
		n int64
	}{
		{syscall.EPERM, 1}, {fs.ErrNotExist, 2}, {syscall.ENOEXEC, 8},
		{syscall.EBADF, 9}, {syscall.EAGAIN, 11}, {syscall.ENOMEM, 12},
		{fs.ErrPermission, 13}, {syscall.EBUSY, 16}, {fs.ErrExist, 17},
		{syscall.EXDEV, 18}, {syscall.ENODEV, 19}, {syscall.ENOTDIR, 20},
		{syscall.EISDIR, 21}, {syscall.EINVAL, 22}, {syscall.ENOTTY, 25},
		{syscall.ENOSPC, 28}, {syscall.EROFS, 30}, {io.ErrClosedPipe, 32},
		{syscall.EPIPE, 32}, {syscall.ENOTEMPTY, 39}, {syscall.ELOOP, 40},
	} {
		if errors.Is(e, item.e) {
			return -item.n
		}
	}
	return -5
}

type file struct {
	seals         uint64
	memoryFile    bool
	pt            *terminal
	master        bool
	lock          uint64
	event         *event
	timer         *intervalTimer
	signals       *signalFD
	watches       map[int]watch
	sock          *socket
	dev           device.File
	disk          disk.Device
	name          string
	node          *vfs.Node
	input, output *stream
	offset        int64
	flags, refs   int
	tty           bool
	data          []byte
}

func (t *task) closefd(fd int) int64 {
	f := t.fds[fd]
	if f == nil {
		return -9
	}
	delete(t.fds, fd)
	delete(t.clo, fd)
	f.refs--
	if f.refs == 0 {
		if f.input != nil && f.input.pipe {
			f.input.Close()
		}
		if f.master {
			i := -f.pt.ID - 1
			delete(t.ptys, i)
			t.FS.Remove("/dev/pts/"+strconv.Itoa(i), false)
		}
		if f.sock != nil {
			f.sock.close()
		}
		if f.dev != nil {
			f.dev.Close()
		}
		if f.output != nil && f.name != "/dev/tty" && f.name != "/dev/console" {
			f.output.Close()
		}
		if f.node != nil {
			return errno(f.node.Close())
		}
	}
	return 0
}
func (t *task) addfd(f *file, base int, clo bool) int64 {
	if base < 0 {
		return -22
	}
	for t.fds[base] != nil {
		base++
	}
	f.refs++
	t.fds[base] = f
	t.clo[base] = clo
	return int64(base)
}
func (t *task) at(fd, ptr uint64) string {
	s, ok := t.String(ptr)
	if !ok || s == "" {
		return ""
	}
	if path.IsAbs(s) {
		return s
	}
	if int32(fd) == -100 {
		return t.abs(s)
	}
	if f := t.fds[int(fd)]; f != nil {
		return strings.TrimSuffix(f.name, "/") + "/" + s
	}
	return ""
}
func (t *task) virtual(name string) []byte {
	if rest, ok := strings.CutPrefix(name, "/sys/class/net/"); ok {
		return t.netStatistic(rest)
	}
	if strings.HasSuffix(name, "/hostname") || strings.HasSuffix(name, "/hosts") {
		name = path.Clean(name)
	}
	switch name {
	case "/proc/net/tcp", "/proc/net/udp", "/etc/resolv.conf", "/etc/hosts":
		return t.netFile(name)
	case "/proc/sys/kernel/hostname", "/etc/hostname":
		return []byte(t.Hostname + "\n")
	case "/proc/sys/kernel/overflowuid", "/proc/sys/kernel/overflowgid":
		return []byte("65534\n")
	case "/proc/uptime":
		uptime := time.Since(t.started)
		var idle time.Duration
		for _, busy := range t.usage.Busy {
			idle += uptime - busy
		}
		return fmt.Appendf(nil, "%.2f %.2f\n", uptime.Seconds(), idle.Seconds())
	case "/proc/stat":
		return t.procStat()
	case "/proc/loadavg":
		running, live := t.taskCounts()
		load := t.usage.Load
		return fmt.Appendf(nil, "%.2f %.2f %.2f %d/%d %d\n", load[0], load[1], load[2], running, live, t.next)
	case "/proc/filesystems":
		return []byte("nodev\trootfs\nnodev\tproc\nnodev\tsysfs\nnodev\ttmpfs\nnodev\tdevpts\n")
	case "/proc/mounts", "/proc/self/mounts":
		return []byte("rootfs / rootfs rw 0 0\nproc /proc proc rw 0 0\nsysfs /sys sysfs ro 0 0\ntmpfs /dev/shm tmpfs rw 0 0\ndevpts /dev/pts devpts rw 0 0\n")
	case "/proc/meminfo":
		return t.procMemInfo()
	case "/proc/cpuinfo":
		const model = "PodKit Goroutine"
		var b []byte
		for i := 0; i < t.CPUs; i++ {
			b = fmt.Appendf(b, "processor\t: %d\nmodel name\t: %s\nFeatures\t: fp asimd\nCPU architecture: 8\n\n", i, model)
		}
		return append(b, "Hardware\t: "+model+"\n"...)
	case "/sys/devices/system/cpu/online", "/sys/devices/system/cpu/possible", "/sys/devices/system/cpu/present":
		if t.CPUs == 1 {
			return []byte("0\n")
		}
		return fmt.Appendf(nil, "0-%d\n", t.CPUs-1)
	}
	if e, ok := t.lookupProc(name); ok {
		return e.data()
	}
	return nil
}

type pageUsage struct {
	owners int
	dirty  bool
}

func (t *task) addressSpaces() map[*memory.Space]bool {
	// Count each address space once even when several threads share it.
	spaces := map[*memory.Space]bool{t.Space: true}
	for _, other := range t.tasks {
		if other.Space != nil {
			spaces[other.Space] = true
		}
	}
	return spaces
}

func (t *task) pageAliases() map[*[memory.PageSize]byte]pageUsage {
	aliases := make(map[*[memory.PageSize]byte]pageUsage)
	for s := range t.addressSpaces() {
		for _, p := range s.AllPages {
			if p.Data == nil || p.PrivateOwners() != 0 {
				continue
			}
			u := aliases[p.Data]
			u.owners++
			u.dirty = u.dirty || p.Dirty
			aliases[p.Data] = u
		}
	}
	return aliases
}

type procMapping struct {
	start, end                 uint64
	prot                       uint8
	shared                     bool
	pss                        float64
	sharedClean, sharedDirty   int
	privateClean, privateDirty int
}

func (m *procMapping) account(u pageUsage) {
	const kb = memory.PageSize / 1024
	m.pss += float64(kb) / float64(u.owners)
	switch {
	case u.owners > 1 && u.dirty:
		m.sharedDirty += kb
	case u.owners > 1:
		m.sharedClean += kb
	case u.dirty:
		m.privateDirty += kb
	default:
		m.privateClean += kb
	}
}

func (t *task) procMaps(details bool) []byte {
	var aliases map[*[memory.PageSize]byte]pageUsage
	if details {
		aliases = t.pageAliases()
	}
	var ranges []procMapping
	var m *procMapping
	for _, a := range sortedPages(t.Space) {
		prot, shared, _ := t.Mapping(a)
		if m == nil || m.end != a || m.prot != prot || m.shared != shared {
			ranges = append(ranges, procMapping{start: a, prot: prot, shared: shared})
			m = &ranges[len(ranges)-1]
		}
		m.end = a + memory.PageSize
		if !details {
			continue
		}
		if p := t.PageAt(a); p != nil && p.Data != nil {
			u := pageUsage{p.PrivateOwners(), p.Dirty}
			if u.owners == 0 {
				u = aliases[p.Data]
			}
			m.account(u)
		}
	}
	// PROT_NONE reservations are not committed and may span many GiB.
	for _, r := range t.Reserved {
		if r.Prot == 0 {
			ranges = append(ranges, procMapping{start: r.Start, end: r.End})
		}
	}
	sort.Slice(ranges, func(i, j int) bool { return ranges[i].start < ranges[j].start })
	var b []byte
	for _, m := range ranges {
		kind := 'p'
		if m.shared {
			kind = 's'
		}
		b = fmt.Appendf(b, "%08x-%08x %c%c%c%c 00000000 00:00 0\n", m.start, m.end,
			"-r"[m.prot&1], "-w"[m.prot>>1&1], "-x"[m.prot>>2&1], kind)
		if details {
			rss := m.sharedClean + m.sharedDirty + m.privateClean + m.privateDirty
			b = fmt.Appendf(b, "Size: %d kB\nRss: %d kB\nPss: %d kB\n", (m.end-m.start)/1024, rss, int(m.pss))
			b = fmt.Appendf(b, "Shared_Clean: %d kB\nShared_Dirty: %d kB\nPrivate_Clean: %d kB\nPrivate_Dirty: %d kB\n",
				m.sharedClean, m.sharedDirty, m.privateClean, m.privateDirty)
		}
	}
	return b
}

func (t *task) open(name string, flags int, mode uint32) int64 {
	if name == "" {
		return -2
	}
	if name == "/dev/ptmx" || strings.HasPrefix(name, "/dev/pts/") {
		return t.openPTY(name, flags)
	}
	if e, ok := t.lookupProc(name); ok {
		if e.link != "" && flags&0x8000 != 0 {
			if flags&0x200000 == 0 {
				return -40
			}
			return t.addfd(&file{name: name, flags: flags}, 0, flags&0x80000 != 0)
		}
		if e.fd != nil {
			return t.addfd(e.fd, 0, flags&0x80000 != 0)
		}
		if e.mode&vfs.TypeMask == vfs.Symlink {
			name = e.link
		} else {
			f := &file{name: e.name, flags: flags}
			if e.mode&vfs.TypeMask == vfs.Directory {
				if flags&3 != 0 {
					return -21
				}
			} else {
				if flags&0x4000 != 0 {
					return -20
				}
				f.data = e.data()
			}
			return t.addfd(f, 0, flags&0x80000 != 0)
		}
	}
	f := &file{name: name, flags: flags}
	// Keep guest edits in the backing file and add the live address only on reads.
	if flags&3 == 0 || path.Clean(name) != "/etc/hosts" {
		f.data = t.virtual(name)
	}
	if f.data == nil {
		n, err := t.FS.Open(name, flags, mode&^t.Umask)
		if err != nil {
			return errno(err)
		}
		f.node = n
		f.name = n.Path()
		f.dev, err = t.Devices.Open(f.name, flags)
		if err != nil {
			n.Close()
			return errno(err)
		}
		if strings.HasPrefix(f.name, "/dev/vd") && len(f.name) == 8 {
			id := int(f.name[7] - 'a')
			if id < len(t.Disks) {
				f.disk = t.Disks[id]
				if flags&3 != 0 && f.disk.ReadOnly() {
					n.Close()
					return -30
				}
			}
		}
		if flags&1024 != 0 {
			f.offset = n.Stat().Size
		}
		if f.name == "/dev/tty" || f.name == "/dev/console" {
			if !t.Cmd.PTY {
				n.Close()
				return -6
			}
			f.tty = true
			if i := t.fds[0]; i != nil {
				f.input = i.input
			}
			if o := t.fds[1]; o != nil {
				f.output = o.output
			}
		}
	}
	return t.addfd(f, 0, flags&0x80000 != 0)
}
func (f *file) info() vfs.Info {
	i := vfs.Info{Mode: 0100666, Nlink: 1, Size: int64(len(f.data)), Ino: 1}
	if f.node != nil {
		i = f.node.Stat()
	}
	if f.input != nil || f.output != nil {
		i.Mode = 0010600
	}
	if f.disk != nil {
		i.Size = f.disk.Size()
		i.Mode = 0060660
	}
	if f.sock != nil {
		i.Mode = 0140777
	}
	if f.tty || f.dev != nil {
		i.Mode = 0020666
	}
	return i
}
func (t *task) stat(ptr uint64, i vfs.Info, extended bool) int64 {
	b := make([]byte, 128)
	if extended {
		b = make([]byte, 256)
		le.PutUint32(b, 0x7ff)
		le.PutUint32(b[4:], 4096)
		le.PutUint32(b[16:], i.Nlink)
		le.PutUint32(b[20:], i.UID)
		le.PutUint32(b[24:], i.GID)
		le.PutUint16(b[28:], uint16(i.Mode))
		le.PutUint64(b[32:], i.Ino)
		le.PutUint64(b[40:], uint64(i.Size))
		le.PutUint64(b[48:], uint64(i.Size+511)/512)
		for j, v := range []int64{i.Atime, 0, i.Ctime, i.Mtime} {
			le.PutUint64(b[64+j*16:], uint64(v/1e9))
			le.PutUint32(b[72+j*16:], uint32(v%1e9))
		}
	} else {
		le.PutUint64(b, 1)
		le.PutUint64(b[8:], i.Ino)
		le.PutUint32(b[16:], i.Mode)
		le.PutUint32(b[20:], i.Nlink)
		le.PutUint32(b[24:], i.UID)
		le.PutUint32(b[28:], i.GID)
		le.PutUint64(b[48:], uint64(i.Size))
		le.PutUint32(b[56:], 4096)
		le.PutUint64(b[64:], uint64(i.Size+511)/512)
		for j, v := range []int64{i.Atime, i.Mtime, i.Ctime} {
			le.PutUint64(b[72+j*16:], uint64(v/1e9))
			le.PutUint64(b[80+j*16:], uint64(v%1e9))
		}
	}
	if !t.Write(ptr, b) {
		return -14
	}
	return 0
}
func (t *task) dirents(f *file, ptr, size uint64) int64 {
	if f == nil {
		return -9
	}
	var entries []vfs.Entry
	var info vfs.Info
	if f.node != nil && f.node.IsDir() {
		var err error
		entries, err = f.node.ReadDir()
		if err != nil {
			return errno(err)
		}
		info = f.node.Stat()
		if f.name == "/proc" {
			entries = t.procEntries(f.name, entries)
		}
	} else if e, ok := t.lookupProc(f.name); ok && e.mode&vfs.TypeMask == vfs.Directory {
		info = e.info(true)
		entries = t.procEntries(f.name, nil)
	} else {
		return -20
	}
	entries = append([]vfs.Entry{{Name: ".", Info: info}, {Name: "..", Info: info}}, entries...)
	var total uint64
	for f.offset < int64(len(entries)) {
		de := entries[f.offset]
		length := (20 + len(de.Name) + 7) &^ 7
		if total+uint64(length) > size {
			if total == 0 {
				return -22
			}
			break
		}
		b := make([]byte, length)
		le.PutUint64(b, de.Ino)
		le.PutUint64(b[8:], uint64(f.offset+1))
		le.PutUint16(b[16:], uint16(length))
		b[18] = byte(de.Mode >> 12)
		copy(b[19:], de.Name)
		if !t.Write(ptr+total, b) {
			return -14
		}
		total += uint64(length)
		f.offset++
	}
	return int64(total)
}
func (t *task) io(f *file, addr, size uint64, write bool, offset *int64) int64 {
	if f == nil {
		return -9
	}
	if f.event != nil {
		return t.eventIO(f, addr, size, write)
	}
	if f.timer != nil || f.signals != nil {
		if offset != &f.offset {
			return -29
		}
		return t.notificationIO(f, addr, size, write)
	}
	if f.sock != nil {
		return t.socketIO(f, addr, size, write)
	}
	if size == 0 {
		return 0
	}
	if write && f.flags&3 == 0 || !write && f.flags&3 == 1 {
		return -9
	}
	size = min(size, 1<<20)
	var b []byte
	fileIO := f.node != nil && f.dev == nil && f.disk == nil && !f.tty
	pipeIO := f.input != nil && f.input.pipe || f.output != nil && f.output.pipe
	if fileIO || pipeIO {
		// File and pipe operations run under the kernel lock and copy
		// synchronously. No buffer escapes to a device or host callback.
		if uint64(cap(t.ioBuffer)) < size {
			t.ioBuffer = make([]byte, size)
		}
		b = t.ioBuffer[:size]
	} else {
		b = make([]byte, size)
	}
	var n int
	var err error
	if write {
		if !t.Read(addr, b) {
			return -14
		}
		switch {
		case f.dev != nil:
			n, err = f.dev.Write(b)
		case f.disk != nil:
			n, err = f.disk.WriteAt(b, *offset)
		case f.output != nil:
			n, err = t.writeOutput(f, b)
		case f.name == "/dev/null" || f.name == "/dev/zero" || f.name == "/dev/random" || f.name == "/dev/urandom":
			n = len(b)
		case f.node != nil:
			if f.seals&8 != 0 || f.seals&4 != 0 && *offset+int64(len(b)) > f.node.Stat().Size {
				return -1
			}
			n, err = f.node.WriteAt(b, *offset)
		default:
			return -9
		}
	} else {
		switch {
		case f.dev != nil:
			n, err = f.dev.Read(b)
		case f.disk != nil:
			n, err = f.disk.ReadAt(b, *offset)
		case f.input != nil:
			n, err = f.input.take(b)
			if err == io.EOF && f.master {
				return -5
			}
			if n == 0 && err == nil {
				if f.flags&nonblock != 0 {
					return -11
				}
				if f.tty && t.terminalReadExpired(f) {
					return 0
				}
				return t.waitStream(f.input, 0)
			}
			if f.tty {
				t.Until = time.Time{}
			}
		case f.name == "/dev/null":
			return 0
		case f.name == "/dev/zero":
			clear(b)
			n = len(b)
		case f.name == "/dev/random" || f.name == "/dev/urandom":
			n, err = rand.Read(b)
		case f.data != nil:
			n, err = bytes.NewReader(f.data).ReadAt(b, *offset)
		case f.node != nil:
			n, err = f.node.ReadAt(b, *offset)
		default:
			return -9
		}
		if n > 0 && !t.Write(addr, b[:n]) {
			return -14
		}
	}
	if n > 0 {
		*offset += int64(n)
		return int64(n)
	}
	if err == io.ErrClosedPipe && f.output != nil && f.output.pipe {
		t.signal(13)
	}
	if errors.Is(err, syscall.EAGAIN) && f.flags&2048 == 0 {
		if write && f.output != nil && f.output.pipe {
			return t.waitStream(f.output, len(b))
		}
		return t.block()
	}
	return errno(err)
}
func (t *task) transfer(num uint64, f *file, ptr, size, off uint64) int64 {
	if f == nil {
		return -9
	}
	pos := &f.offset
	offset := int64(off)
	if num >= 67 {
		if offset < 0 {
			return -22
		}
		if f.input != nil || f.output != nil || f.sock != nil {
			return -29
		}
		pos = &offset
	}
	if num <= 64 || num == 67 || num == 68 {
		return t.io(f, ptr, size, num&1 == 0, pos)
	}
	if size > 1024 {
		return -22
	}
	var result int64
	for i := range size {
		a := ptr + i*16
		var vec [16]byte
		if !t.Read(a, vec[:]) {
			if result > 0 {
				return result
			}
			return -14
		}
		n := le.Uint64(vec[8:])
		v := t.io(f, le.Uint64(vec[:]), n, num&1 == 0, pos)
		if result != 0 && (v < 0 || t.waiting) {
			t.waiting = false
			return result
		}
		if v < 0 {
			return v
		}
		result += v
		if uint64(v) < n {
			break
		}
	}
	return result
}
func (t *task) hostCommand(fn hostcmd.Handler) {
	env := map[string]string{}
	for _, s := range t.Env {
		k, v, _ := strings.Cut(s, "=")
		env[k] = v
	}
	c := hostcmd.Invocation{Name: path.Base(t.Exe), Args: t.Args[1:], Env: env, Dir: t.Dir, PID: uint32(t.ID), UID: t.UID, GID: t.GID, Rows: t.Cmd.Rows, Cols: t.Cmd.Cols, Stdin: bytes.NewReader(nil), Stdout: io.Discard, Stderr: io.Discard}
	ctx, cancel := context.WithCancel(t.ctx)
	t.stopHost = cancel
	for i := range 3 {
		f := t.fds[i]
		if f == nil {
			continue
		}
		c.TTY[i] = f.tty
		stream := commandStream{t, f, ctx}
		switch i {
		case 0:
			c.Stdin = stream
		case 1:
			c.Stdout = stream
		case 2:
			c.Stderr = stream
		}
	}
	t.Stopped = true
	t.wg.Go(func() { code, err := fn(ctx, c); t.mu.Lock(); defer t.mu.Unlock(); t.exit(int(code), 0, err) })
}

type commandStream struct {
	t   *task
	f   *file
	ctx context.Context
}

func (s commandStream) Read(buf []byte) (int, error) {
	if len(buf) == 0 {
		return 0, nil
	}
	if in := s.f.input; in != nil {
		for {
			n, err := in.take(buf)
			if n != 0 || err != nil {
				return n, err
			}
			select {
			case <-s.ctx.Done():
				return 0, s.ctx.Err()
			case <-in.wake:
			}
		}
	}
	s.t.mu.Lock()
	defer s.t.mu.Unlock()
	if s.t.Exited {
		return 0, io.ErrClosedPipe
	}
	f := s.f
	if f.node == nil || f.name == "/dev/null" {
		return 0, io.EOF
	}
	n, err := f.node.ReadAt(buf, f.offset)
	f.offset += int64(n)
	return n, err
}
func (s commandStream) Write(buf []byte) (int, error) {
	s.t.mu.Lock()
	defer s.t.mu.Unlock()
	if s.t.Exited {
		return 0, io.ErrClosedPipe
	}
	f := s.f
	if f.output != nil {
		return s.t.writeOutput(f, buf)
	}
	if f.name == "/dev/null" {
		return len(buf), nil
	}
	if f.node == nil {
		return 0, io.ErrClosedPipe
	}
	n, err := f.node.WriteAt(buf, f.offset)
	f.offset += int64(n)
	return n, err
}

func (t *task) sendfile(out, in *file, pos, size uint64) int64 {
	if in == nil || out == nil || in.flags&3 == 1 || out.flags&3 == 0 {
		return -9
	}
	if in.node == nil || out.sock != nil || out.dev != nil || out.disk != nil {
		return -22
	}
	off := in.offset
	if pos != 0 {
		off = int64(t.Uint64(pos))
	}
	if off < 0 {
		return -22
	}
	b := make([]byte, min(size, 1<<20))
	n, err := in.node.ReadAt(b, off)
	if n == 0 {
		return errno(err)
	}
	b = b[:n]
	switch {
	case out.output != nil:
		n, err = t.writeOutput(out, b)
	case out.name == "/dev/null":
		n = len(b)
	case out.node != nil:
		n, err = out.node.WriteAt(b, out.offset)
	default:
		return -22
	}
	if n == 0 {
		return errno(err)
	}
	out.offset += int64(n)
	off += int64(n)
	if pos != 0 {
		if !t.Put64(pos, uint64(off)) {
			return -14
		}
	} else {
		in.offset = off
	}
	return int64(n)
}

func (f *file) resize(size int64) int64 {
	old := f.node.Stat().Size
	if size < old && f.seals&2 != 0 || size > old && f.seals&4 != 0 {
		return -1
	}
	return errno(f.node.Truncate(size))
}
func (f *file) allocate(mode, off, length uint64) int64 {
	if f == nil || f.node == nil || f.flags&3 == 0 {
		return -9
	}
	if int64(off) < 0 || int64(length) <= 0 || int64(off+length) < 0 {
		return -22
	}
	switch mode {
	case 0:
		if int64(off+length) > f.node.Stat().Size {
			return f.resize(int64(off + length))
		}
		return 0
	case 1:
		return 0
	case 3:
		if f.seals&8 != 0 {
			return -1
		}
		return errno(f.node.PunchHole(int64(off), int64(length)))
	default:
		return -95
	}
}
