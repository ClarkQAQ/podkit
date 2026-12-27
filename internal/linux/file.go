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
		{fs.ErrPermission, 13}, {syscall.EBUSY, 16},
		{syscall.ENOTEMPTY, 39}, {fs.ErrExist, 17}, // ENOTEMPTY also matches fs.ErrExist.
		{syscall.EXDEV, 18}, {syscall.ENODEV, 19}, {syscall.ENOTDIR, 20},
		{syscall.EISDIR, 21}, {syscall.EINVAL, 22}, {syscall.ENOTTY, 25},
		{syscall.ENOSPC, 28}, {syscall.EROFS, 30}, {io.ErrClosedPipe, 32},
		{syscall.EPIPE, 32}, {syscall.ELOOP, 40},
		{syscall.ENOTSUP, 95}, {syscall.ENAMETOOLONG, 36}, {syscall.EFBIG, 27}, {syscall.EDQUOT, 122}, {syscall.ERANGE, 34},
	} {
		if errors.Is(e, item.e) {
			return -item.n
		}
	}
	return -5
}

type file struct {
	bpf           *bpfMap
	secret        *memory.Secret
	listener      uint64
	listenerOwner *Kernel
	uffd          *userfault
	ruleset       *landlockRuleset
	denied        uint64 // optional Landlock rights unavailable at open
	perf          *perfEvent
	ns            namespace
	hungup        bool
	mount         *mountContext
	ring          *ioRing
	mq            *messageQueue
	notify        *inotify
	noNotify      bool
	ofd           int
	locks         *lockTable
	fifoGen       uint64
	pidfd         int
	memfd         *uint64 // Seals belong to the inode, including across procfs reopens.
	pt            *terminal
	master        bool
	lock          uint64
	event         *event
	timer         *intervalTimer
	signals       *signalFD
	watches       map[watchKey]*watch
	watchers      map[watchKey]*watch
	candidates    map[watchKey]*watch
	change        chan struct{}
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

// The last reference can be a descriptor, an in-flight SCM_RIGHTS
// message or an asynchronous request.
func (f *file) releaseResources() {
	if f.listenerOwner != nil {
		f.listenerOwner.closeListener(f.listener)
		f.listenerOwner = nil
	}
	f.closeMemory()
	f.releaseLocks()
}

func (t *task) closefd(fd int) int64 {
	f := t.fds[fd]
	if f == nil {
		return -9
	}
	delete(t.fds, fd)
	delete(t.clo, fd)
	if f.mq != nil && f.mq.PID == t.Group {
		f.mq.finishNotify(2)
	}
	f.refs--
	if len(t.locks.Records) != 0 && f.node != nil {
		t.locks.dropRecords(f, t.lockOwner())
	}
	if f.refs == 0 {
		f.releaseResources()
		if f.ns.ID > 8 {
			t.releaseNS(f.ns.ID)
		}
		if f.mq != nil {
			f.mq.Open--
			if f.mq.Open == 0 && f.mq.Name == "" {
				delete(t.queues, f.mq.ID)
			}
		}
		if f.notify != nil {
			f.closeNotify()
		}
		if f.node != nil && !f.noNotify && f.flags&0x200000 == 0 && len(t.notifiers) != 0 {
			mask := uint32(inCloseRead)
			if f.flags&3 != 0 {
				mask = inCloseWrite
			}
			if f.node.IsDir() {
				mask |= inDir
			}
			t.inodeEvent(f.node, f.node.Path(), mask, 0)
		} else if f.node != nil && len(t.notifiers) != 0 {
			// O_PATH does not emit a close event but can hold an unlinked inode.
			if info := f.node.Stat(); info.Nlink == 0 {
				for observer := range t.notifiers {
					if observer.notify.Fan != nil {
						t.fanDelete(observer.notify, f.node.Path(), info.Ino, 0)
					}
				}
			}
		}
		f.detachWatches()
		if f.perf != nil {
			f.perf.close()
		}
		if f.ring != nil {
			f.closeRing()
		}
		named := f.closeFIFO()
		if !named && f.input != nil && f.input.pipe {
			f.input.Close()
		}
		if f.master {
			i := -f.pt.ID - 1
			delete(t.ptys, i)
			t.fs().Remove("/dev/pts/"+strconv.Itoa(i), false)
		}
		if f.sock != nil {
			f.sock.close()
		}
		if f.dev != nil {
			f.dev.Close()
		}
		if !named && f.output != nil && f.name != "/dev/tty" && f.name != "/dev/console" {
			f.closeOutput()
		}
		if f.node != nil {
			if id := f.node.MountNamespace(); id > 8 && id != t.MntNS {
				t.releaseNS(id)
			}
			return errno(f.node.Close())
		}
	}
	return 0
}
func (t *task) freeFD(base int) int {
	limit := t.limit(7)[0]
	for uint64(base) < limit && t.fds[base] != nil {
		base++
	}
	if uint64(base) >= limit {
		return -24
	}
	return base
}
func (t *task) hasOpenInode(id uint64, write bool) bool {
	for _, task := range t.tasks {
		for _, f := range task.fds {
			if f.node != nil && (!write || f.flags&3 != 0) && f.node.Stat().Ino == id {
				return true
			}
		}
	}
	return false
}

func (t *task) addfd(f *file, base int, clo bool) int64 {
	if base < 0 {
		return -22
	}
	base = t.freeFD(base)
	if base < 0 {
		return int64(base)
	}
	f.refs++
	t.fds[base] = f
	t.clo[base] = clo
	return int64(base)
}
func (t *task) virtual(name string) []byte {
	name = t.fs().VirtualPath(name)
	if rest, ok := strings.CutPrefix(name, "/sys/class/net/"); ok {
		return t.netStatistic(rest)
	}
	if strings.HasSuffix(name, "/hostname") || strings.HasSuffix(name, "/hosts") {
		name = path.Clean(name)
	}
	switch name {
	case "/proc/net/tcp", "/proc/net/udp", "/proc/net/tcp6", "/proc/net/udp6", "/proc/net/dev", "/proc/net/unix", "/proc/net/route", "/etc/resolv.conf", "/etc/hosts":
		return t.netFile(name)
	case "/proc/diskstats":
		return t.diskStats(false)
	case "/proc/partitions":
		return t.diskStats(true)
	case "/proc/version":
		return []byte("Linux version " + kernelRelease + " (PodKit) " + kernelBuild + "\n")
	case "/proc/sys/kernel/osrelease":
		return []byte(kernelRelease + "\n")
	case "/proc/sys/kernel/ostype":
		return []byte("Linux\n")
	case "/proc/sys/kernel/version":
		return []byte(kernelBuild + "\n")
	case "/proc/sys/kernel/ctrl-alt-del":
		if t.cadDisabled {
			return []byte("0\n")
		}
		return []byte("1\n")
	case "/proc/sys/kernel/dmesg_restrict":
		return []byte("1\n")
	case "/proc/sys/kernel/unprivileged_bpf_disabled":
		return []byte(strconv.Itoa(int(t.UnprivilegedBPFDisabled)) + "\n")
	case "/proc/sys/kernel/hostname", "/etc/hostname":
		return []byte(t.hostName() + "\n")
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
		var b []byte
		for _, name := range filesystemTypes {
			b = append(b, "nodev\t"+name+"\n"...)
		}
		return b
	case "/proc/mounts", "/proc/self/mounts":
		return t.procMounts(false)
	case "/proc/meminfo":
		return t.procMemInfo()
	case "/proc/cpuinfo":
		if t.isX86() {
			var b []byte
			for i := 0; i < t.CPUs; i++ {
				b = fmt.Appendf(b, "processor\t: %d\nvendor_id\t: GenuineIntel\nmodel name\t: PodKit x86-64\nflags\t\t: fpu tsc cx8 cmov clflush mmx fxsr sse sse2 syscall nx lm cx16 popcnt lahf_lm\n\n", i)
			}
			return b
		}
		const model = "PodKit Goroutine"
		var b []byte
		for i := 0; i < t.CPUs; i++ {
			b = fmt.Appendf(b, "processor\t: %d\nmodel name\t: %s\nFeatures\t: fp asimd cpuid\nCPU architecture: 8\n\n", i, model)
		}
		return append(b, "Hardware\t: "+model+"\n"...)
	case "/sys/devices/system/cpu/online", "/sys/devices/system/cpu/possible", "/sys/devices/system/cpu/present":
		if t.CPUs == 1 {
			return []byte("0\n")
		}
		return fmt.Appendf(nil, "0-%d\n", t.CPUs-1)
	}
	if e, ok := t.procEntry(name); ok {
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
	prot, pkey                 uint8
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
		key := t.ProtectionKeys[a]
		if m == nil || m.end != a || m.prot != prot || m.shared != shared || m.pkey != key {
			ranges = append(ranges, procMapping{start: a, prot: prot, shared: shared, pkey: key})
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
	// Uncommitted reservations may span many GiB.
	for _, r := range t.Unpopulated() {
		if !r.Committed() {
			prot := r.Prot
			if nominal, guarded := t.Guards[r.Start]; guarded {
				prot = nominal
			}
			ranges = append(ranges, procMapping{start: r.Start, end: r.End, prot: prot, pkey: t.ProtectionKeys[r.Start]})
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
			if t.isX86() {
				b = fmt.Appendf(b, "ProtectionKey: %d\n", m.pkey)
			}
		}
	}
	return b
}

func (t *task) creator() vfs.Creator {
	return t.fs().As(t.ids(false).FS, t.ids(true).FS, t.hasCapability(capSysResource))
}

func (t *task) open(name string, flags int, mode uint32) int64 {
	return t.openFile(name, flags, mode, false)
}

func (t *task) openFile(name string, flags int, mode uint32, anonymous bool) int64 {
	if t.Limits != nil && t.freeFD(0) < 0 {
		return -24
	}
	if t.opening != nil {
		return t.finishFIFO()
	}
	if name == "" {
		return -2
	}
	var denied uint64
	if !anonymous && len(t.Landlock) != 0 {
		var err int64
		denied, err = t.landlockOpen(name, flags)
		if err != 0 {
			return err
		}
	}
	canonical := t.fs().VirtualPath(name)
	if canonical == "/dev/ptmx" || strings.HasPrefix(canonical, "/dev/pts/") {
		fd := t.openPTY(canonical, flags)
		if fd >= 0 {
			t.fds[int(fd)].denied = denied
		}
		return fd
	}
	if e, ok := t.procEntry(canonical); ok {
		if e.link != "" && !t.landlockTrace(e.task) {
			return -13
		}
		if e.link != "" && flags&0x8000 != 0 {
			if flags&0x200000 == 0 {
				return -40
			}
			return t.addfd(&file{name: name, flags: flags}, 0, flags&0x80000 != 0)
		}
		if e.ns.ID != 0 {
			return t.addfd(&file{name: e.link, ns: e.ns, flags: flags}, 0, flags&cloexec != 0)
		}
		if e.fd != nil {
			if len(t.Landlock) != 0 && e.fd.node != nil && e.fd.memfd == nil {
				return t.open(e.fd.node.Path(), flags, mode)
			}
			if e.fd.node != nil && e.fd.info().Mode&vfs.TypeMask == vfs.Regular {
				return t.reopenRegular(e.fd, flags, denied)
			}
			return t.addfd(e.fd, 0, flags&0x80000 != 0)
		}
		if e.mode&vfs.TypeMask == vfs.Symlink {
			name = e.link
		} else {
			f := &file{name: e.name, flags: flags}
			if canonical != name {
				f.name = name
			}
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
	f := &file{name: name, flags: flags, denied: denied}
	// Keep guest edits in the backing file and add the live address only on reads.
	if flags&3 == 0 || path.Clean(name) != "/etc/hosts" {
		f.data = t.virtual(name)
	}
	if f.data == nil {
		creating := false
		if flags&64 != 0 && len(t.notifiers) > 0 {
			_, err := t.fs().Lookup(name, false)
			creating = errors.Is(err, fs.ErrNotExist)
		}
		n, err := t.creator().Open(name, flags, mode&^t.Umask)
		if err != nil {
			return errno(err)
		}
		f.node = n
		f.name = n.Path()
		if len(t.notifiers) != 0 && flags&0x200000 == 0 {
			if creating {
				t.pathEvent(f.name, inCreate, 0)
			}
			mask := uint32(inOpen)
			if n.IsDir() {
				mask |= inDir
			}
			t.pathEvent(f.name, mask, 0)
			if !creating && flags&512 != 0 {
				t.pathEvent(f.name, inModify, 0)
			}
		}
		if flags&0x200000 == 0 && n.Stat().Mode&vfs.TypeMask == vfs.FIFO {
			return t.openFIFO(f)
		}
		if flags&0x200000 != 0 {
			return t.addfd(f, 0, flags&cloexec != 0)
		}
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

// Opening a procfs descriptor link creates an independent file description.
// The inode and its seals remain shared, but offsets and access modes do not.
func (t *task) reopenRegular(src *file, flags int, denied uint64) int64 {
	fd := t.freeFD(0)
	if fd < 0 {
		return int64(fd)
	}
	const create, excl, trunc, pathOnly = 0x40, 0x80, 0x200, 0x200000
	if flags&pathOnly != 0 {
		flags &= pathOnly | 0x4000 | 0x8000 | cloexec
	}
	if flags&trunc != 0 && src.seals()&sealShrink != 0 && src.node.Stat().Size > 0 {
		return -1
	}
	n, err := src.node.Reopen(flags)
	if err != nil {
		return errno(err)
	}
	f := &file{name: n.Path(), node: n, flags: flags &^ (create | excl | trunc), memfd: src.memfd, denied: denied}
	return t.addfd(f, fd, flags&cloexec != 0)
}

func (f *file) info() vfs.Info {
	i := vfs.Info{Mode: 0100666, Nlink: 1, Size: int64(len(f.data)), Ino: 1}
	if f.secret != nil {
		i.Mode, i.Size = 0100600, int64(f.secret.Size)
	}
	if f.node != nil {
		i = f.node.Stat()
	}
	if (f.input != nil || f.output != nil) && f.node == nil {
		i.Mode = 0010600
	}
	if f.ns.ID != 0 {
		i.Ino = f.ns.ino()
		i.Mode = 0100444
	}
	if f.disk != nil {
		i.Size = f.disk.Size()
		i.Mode = 0060660
	}
	if f.sock != nil {
		i.Mode = 0140777
		i.Ino = f.sock.inode
	}
	if f.tty || f.dev != nil {
		i.Mode = 0020666
	}
	return i
}
func (t *task) statx(ptr uint64, i vfs.Info, mask, id uint64) int64 {
	const mountID, uniqueID = 0x1000, 0x4000
	var b [256]byte
	// Both variants occupy stx_mnt_id. The unique ID takes precedence.
	idType := uint32(mountID)
	if mask&uniqueID != 0 {
		idType = uniqueID
	}
	le.PutUint32(b[:], 0x7ff|idType)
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
	le.PutUint64(b[144:], id)
	return t.copyout(ptr, b[:])
}

func (t *task) stat(ptr uint64, i vfs.Info) int64 {
	b := make([]byte, 128)
	le.PutUint64(b, 1)
	le.PutUint64(b[8:], i.Ino)
	if t.isX86() {
		b = append(b, make([]byte, 16)...)
		le.PutUint64(b[16:], uint64(i.Nlink))
		le.PutUint32(b[24:], i.Mode)
		le.PutUint32(b[28:], i.UID)
		le.PutUint32(b[32:], i.GID)
	} else {
		le.PutUint32(b[16:], i.Mode)
		le.PutUint32(b[20:], i.Nlink)
		le.PutUint32(b[24:], i.UID)
		le.PutUint32(b[28:], i.GID)
	}
	le.PutUint64(b[48:], uint64(i.Size))
	le.PutUint32(b[56:], 4096)
	le.PutUint64(b[64:], uint64(i.Size+511)/512)
	for j, v := range []int64{i.Atime, i.Mtime, i.Ctime} {
		le.PutUint64(b[72+j*16:], uint64(v/1e9))
		le.PutUint64(b[80+j*16:], uint64(v%1e9))
	}
	return t.copyout(ptr, b)
}

func (t *task) dirents(f *file, ptr, size uint64, legacy bool) int64 {
	if f == nil || f.flags&0x200000 != 0 {
		return -9
	}
	var entries []vfs.Entry
	var info vfs.Info
	var start int64
	if f.node != nil && f.node.IsDir() {
		var err error
		name := t.fs().VirtualPath(f.name)
		proc := name == "/proc" || name == "/proc/net"
		if proc {
			entries, err = f.node.ReadDir()
		} else {
			// The shortest aligned record is 24 bytes. Fetch one even for
			// smaller buffers to distinguish end of directory from EINVAL.
			start = max(f.offset-2, 0)
			entries, err = f.node.ReadDirAt(start, max(int64(size/24), 1))
		}
		if err != nil {
			return errno(err)
		}
		info = f.node.Stat()
		if proc {
			entries = t.procEntries(name, entries)
		}
	} else if e, ok := t.lookupProc(f.name); ok && e.mode&vfs.TypeMask == vfs.Directory {
		info = e.info(true)
		entries = t.procEntries(e.name, nil)
	} else {
		return -20
	}
	dots := [2]vfs.Entry{{Name: ".", Info: info}, {Name: "..", Info: info}}
	var total uint64
	var buf []byte
	for f.offset < 2+start+int64(len(entries)) {
		var de vfs.Entry
		if f.offset < 2 {
			de = dots[f.offset]
		} else {
			de = entries[f.offset-2-start]
		}
		length := (20 + len(de.Name) + 7) &^ 7
		if total+uint64(length) > size {
			if total == 0 {
				return -22
			}
			break
		}
		if cap(buf) < length {
			buf = make([]byte, length)
		}
		b := buf[:length]
		clear(b)
		le.PutUint64(b, de.Ino)
		le.PutUint64(b[8:], uint64(f.offset+1))
		le.PutUint16(b[16:], uint16(length))
		if legacy {
			copy(b[18:], de.Name)
			b[len(b)-1] = byte(de.Mode >> 12)
		} else {
			b[18] = byte(de.Mode >> 12)
			copy(b[19:], de.Name)
		}
		if !t.Write(ptr+total, b) {
			return -14
		}
		total += uint64(length)
		f.offset++
	}
	return int64(total)
}
func (t *task) io(f *file, addr, size uint64, write bool, offset *int64) int64 {
	if f == nil || f.flags&0x200000 != 0 {
		return -9
	}
	if f.perf != nil {
		if write {
			return -22
		}
		if offset != &f.offset {
			return -29
		}
		return t.readPerf(f.perf, addr, size)
	}
	if f.hungup {
		if write {
			return -5
		}
		return 0
	}
	if f.bpf != nil {
		if write && f.flags&3 == 0 || !write && f.flags&3 == 1 {
			return -9
		}
		return -22
	}
	if f.ring != nil || f.ruleset != nil {
		return -22
	}
	if len(f.watchers) != 0 && f.sock == nil {
		defer t.updateEdges(f)
	}
	if f.secret != nil {
		return -22
	}
	if f.uffd != nil {
		if write {
			return -22
		}
		if offset != &f.offset {
			return -29
		}
		return t.readFaults(f, addr, size)
	}
	if f.notify != nil {
		if write && f.notify.Fan != nil {
			return t.writeFan(addr, size)
		}
		if write {
			return -9
		}
		if offset != &f.offset {
			return -29
		}
		return t.readNotify(f, addr, size)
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
	if write && t.Limits != nil {
		var e int64
		size, e = t.fileWriteSize(f, *offset, size)
		if e != 0 {
			return e
		}
	}
	size = min(size, 1<<20)
	var b []byte
	fileIO := f.node != nil && f.dev == nil && f.disk == nil && !f.tty
	pipeIO := f.input != nil && f.input.pipe || f.output != nil && f.output.pipe
	streamRead := !write && f.input != nil && f.dev == nil && f.disk == nil
	if !streamRead && (fileIO || pipeIO) {
		// File and pipe operations run under the kernel lock and copy
		// synchronously. No buffer escapes to a device or host callback.
		if uint64(cap(t.ioBuffer)) < size {
			t.ioBuffer = make([]byte, size)
		}
		b = t.ioBuffer[:size]
	} else if !streamRead {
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
			n, err = t.diskIO(f, b, *offset, true)
		case f.output != nil:
			n, err = t.writeOutput(f, b)
		case f.name == "/dev/null" || f.name == "/dev/zero" || f.name == "/dev/random" || f.name == "/dev/urandom":
			n = len(b)
		case f.node != nil:
			if f.seals()&sealWrites != 0 || f.seals()&sealGrow != 0 && (f.flags&0x400 != 0 || *offset+int64(len(b)) > f.node.Stat().Size) {
				return -1
			}
			n, err = f.node.WriteAs(b, offset, t.hasCapability(capSysResource))
			offset = nil // WriteAs already advanced the position, including O_APPEND.
		default:
			return -9
		}
	} else {
		switch {
		case f.dev != nil:
			n, err = f.dev.Read(b)
		case f.disk != nil:
			n, err = t.diskIO(f, b, *offset, false)
		case streamRead:
			// A userfault can restart this syscall, so consume bytes only
			// after copying them to the guest succeeds.
			n, err = f.input.takeTo(int(size), f.flags&nonblock != 0, func(src []byte) bool { return t.Write(addr, src) })
			if err == syscall.EFAULT {
				return -14
			}
			if err == io.EOF && f.master {
				return -5
			}
			if n == 0 && err == nil {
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
		if n > 0 && !streamRead && !t.Write(addr, b[:n]) {
			return -14
		}
	}
	if n > 0 {
		if f.node != nil && !f.noNotify && len(t.notifiers) > 0 {
			mask := uint32(inAccess)
			if write {
				mask = inModify
			}
			t.inodeEvent(f.node, f.node.Path(), mask, 0)
		}
		if offset != nil {
			*offset += int64(n)
		}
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
		// A partial readv must not start a host read for the next vector.
		if num == 65 && result > 0 && f.input != nil && !f.input.ready() {
			break
		}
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
	return f.node.WriteAs(buf, &f.offset, s.t.hasCapability(capSysResource))
}

func (f *file) resize(size int64) int64 {
	old := f.node.Stat().Size
	if size < old && f.seals()&sealShrink != 0 || size > old && f.seals()&sealGrow != 0 {
		return -1
	}
	return errno(f.node.Truncate(size))
}
func (f *file) allocate(mode, off, length uint64, exempt bool) int64 {
	if f == nil || f.node == nil || f.flags&3 == 0 {
		return -9
	}
	if int64(off) < 0 || int64(length) <= 0 || int64(off+length) < 0 {
		return -22
	}
	if mode <= 1 && f.node.QuotaTypes() != 0 {
		end := int64(off + length)
		if mode == 0 && f.seals()&sealGrow != 0 && end > f.node.Stat().Size {
			return -1
		}
		return errno(f.node.Preallocate(int64(off), end, mode == 1, exempt))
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
		if f.seals()&sealWrites != 0 {
			return -1
		}
		return errno(f.node.PunchHole(int64(off), int64(length)))
	default:
		return -95
	}
}
