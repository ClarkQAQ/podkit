package linux

import (
	"fmt"
	"hash/fnv"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/ClarkQAQ/podkit/internal/memory"
	"github.com/ClarkQAQ/podkit/internal/vfs"
)

var procFiles = []string{"cmdline", "comm", "environ", "maps", "mounts", "smaps", "stat", "statm", "status"}

type procEntry struct {
	*task
	name, leaf string
	thread     bool
	link       string
	fd         *file
	mode       uint32
}

func (t *task) tgid() int {
	if t.Group != 0 {
		return t.Group
	}
	return t.ID
}

func (t *task) procTask(id string) *task {
	pid, err := strconv.Atoi(id)
	if err != nil || pid < 0 || strconv.Itoa(pid) != id {
		return nil
	}
	if pid == t.ID {
		return t
	}
	return t.tasks[pid]
}

// Resolve names from the live task table. Only group leaders appear in
// /proc, but a thread is addressable both by tid and under its group.
func (t *task) lookupProc(name string) (procEntry, bool) {
	var e procEntry
	if !strings.HasPrefix(name, "/proc/") {
		return e, false
	}
	id, leaf, _ := strings.Cut(strings.TrimPrefix(path.Clean(name), "/proc/"), "/")
	if id == "self" || id == "thread-self" {
		target := strconv.Itoa(t.tgid())
		if id == "thread-self" {
			target += "/task/" + strconv.Itoa(t.ID)
		}
		if leaf == "" {
			e.link = target
		}
		id, leaf, _ = strings.Cut(strings.TrimSuffix(target+"/"+leaf, "/"), "/")
	}
	p := t.procTask(id)
	if p == nil {
		return e, false
	}
	e.name = path.Join("/proc", id, leaf)
	e.thread = p.ID != p.tgid()
	if strings.HasPrefix(leaf, "task/") {
		tid, rest, _ := strings.Cut(leaf[5:], "/")
		q := t.procTask(tid)
		if q == nil || q.tgid() != p.tgid() {
			return e, false
		}
		p, leaf, e.thread = q, rest, true
	}
	e.task, e.leaf = p, leaf
	switch {
	case leaf == "" || leaf == "task" && !e.thread:
		e.mode = vfs.Directory | 0555
	case leaf == "fd":
		e.mode = vfs.Directory | 0500
	case strings.HasPrefix(leaf, "fd/"):
		n, err := strconv.Atoi(leaf[3:])
		if err != nil || p.fds[n] == nil || strconv.Itoa(n) != leaf[3:] {
			return e, false
		}
		e.fd = p.fds[n]
		e.link = e.fd.name
		e.mode = vfs.Symlink | 0700
	case leaf == "exe" || leaf == "cwd" || leaf == "root":
		if p.Exited {
			return e, false
		}
		e.mode = vfs.Symlink | 0777
		switch leaf {
		case "exe":
			e.link = p.Exe
		case "cwd":
			e.link = p.Dir
		case "root":
			e.link = "/"
		}
	case slices.Contains(procFiles, leaf):
		e.mode = vfs.Regular | 0444
	default:
		return e, false
	}
	return e, true
}

func (e procEntry) info(follow bool) vfs.Info {
	h := fnv.New64a()
	h.Write([]byte(e.name))
	start := e.started.UnixNano() + int64(e.StartedTicks)*int64(clockTick)
	i := vfs.Info{Ino: h.Sum64(), Mode: e.mode, UID: e.UID, GID: e.GID, Nlink: 1, Atime: start, Ctime: start, Mtime: start}
	if e.link != "" && !follow {
		i.Mode, i.Size = vfs.Symlink|0777, int64(len(e.link))
	}
	if i.Mode&vfs.TypeMask == vfs.Directory {
		i.Nlink = 2
	}
	return i
}

func (t *task) procEntries(name string, entries []vfs.Entry) []vfs.Entry {
	var ids []int
	var names []string
	if name == "/proc" {
		names = []string{"cpuinfo", "uptime", "meminfo", "stat", "loadavg", "mounts", "filesystems", "self", "thread-self"}
		entries = slices.DeleteFunc(entries, func(de vfs.Entry) bool { return slices.Contains(names, de.Name) })
		for id, p := range t.tasks {
			if p.tgid() == id {
				ids = append(ids, id)
			}
		}
	} else if e, ok := t.lookupProc(name); ok {
		switch e.leaf {
		case "task":
			for id, p := range t.tasks {
				if p.tgid() == e.tgid() {
					ids = append(ids, id)
				}
			}
		case "fd":
			for fd := range e.fds {
				ids = append(ids, fd)
			}
		case "":
			names = append(names, procFiles...)
			names = append(names, "exe", "cwd", "root", "fd")
			if !e.thread {
				names = append(names, "task")
			}
		}
	}
	slices.Sort(ids)
	for _, id := range ids {
		names = append(names, strconv.Itoa(id))
	}
	for _, child := range names {
		p := name + "/" + child
		if e, ok := t.lookupProc(p); ok {
			entries = append(entries, vfs.Entry{Name: child, Info: e.info(false)})
		} else if name == "/proc" {
			entries = append(entries, vfs.Entry{Name: child, Info: vfs.Info{Mode: vfs.Regular | 0444, Ino: 1, Nlink: 1}})
		}
	}
	return entries
}

func (e procEntry) data() []byte {
	comm := strings.TrimRight(string(e.Comm[:]), "\x00")
	if comm == "" && e.Exe != "" {
		comm = path.Base(e.Exe)
	}
	switch e.leaf {
	case "comm":
		return []byte(comm + "\n")
	case "cmdline", "environ":
		items := e.Args
		if e.leaf == "environ" {
			items = e.Env
		}
		if e.Exited || len(items) == 0 {
			return []byte{}
		}
		return []byte(strings.Join(items, "\x00") + "\x00")
	case "maps", "smaps":
		if e.Space == nil {
			return []byte{}
		}
		return e.procMaps(e.leaf == "smaps")
	case "mounts":
		return e.virtual("/proc/mounts")
	case "stat", "statm", "status":
		return e.stats(comm)
	}
	return nil
}

func (e procEntry) stats(comm string) []byte {
	var size, resident, shared, text, data uint64
	if e.Space != nil {
		for _, p := range e.AllPages {
			size++
			if p.Prot&memory.Exec != 0 {
				text++
			} else if p.Prot&memory.Write != 0 {
				data++
			}
			if p.Data != nil {
				resident++
				if p.PrivateOwners() == 0 {
					shared++
				}
			}
		}
		for _, r := range e.Reserved {
			n := (r.End - r.Start) / memory.PageSize
			size += n
			if r.Prot&memory.Write != 0 {
				data += n
			}
		}
	}
	if e.leaf == "statm" {
		return fmt.Appendf(nil, "%d %d %d %d 0 %d 0\n", size, resident, shared, text, data)
	}
	state := "R (running)"
	switch {
	case e.Exited:
		state = "Z (zombie)"
	case e.Stopped && e.stopHost == nil:
		state = "T (stopped)"
	case e.waiting || e.VForkChild != 0 || e.stopHost != nil:
		state = "S (sleeping)"
	}
	parent := e.Parent
	if leader := e.tasks[e.tgid()]; leader != nil {
		parent = leader.Parent
	}
	if p := e.tasks[parent]; p != nil {
		parent = p.tgid()
	}
	threads, cpu := 1, e.CPUTime
	if !e.thread {
		cpu += e.ExitedCPU
	}
	for _, p := range e.tasks {
		if p.ID != e.ID && p.tgid() == e.tgid() {
			threads++
			if !e.thread {
				cpu += p.CPUTime
			}
		}
	}
	if e.leaf == "status" {
		const kb = memory.PageSize / 1024
		b := fmt.Appendf(nil, "Name:\t%s\nUmask:\t%04o\nState:\t%s\nTgid:\t%d\nPid:\t%d\nPPid:\t%d\nTracerPid:\t0\n", comm, e.Umask, state, e.tgid(), e.ID, parent)
		b = fmt.Appendf(b, "Uid:\t%[1]d\t%[1]d\t%[1]d\t%[1]d\nGid:\t%[2]d\t%[2]d\t%[2]d\t%[2]d\n", e.UID, e.GID)
		b = fmt.Appendf(b, "VmSize:\t%d kB\nVmRSS:\t%d kB\nVmData:\t%d kB\nVmExe:\t%d kB\nVmSwap:\t0 kB\n", size*kb, resident*kb, data*kb, text*kb)
		return fmt.Appendf(b, "Threads:\t%d\nSigPnd:\t%016x\nSigBlk:\t%016x\n", threads, e.Pending, e.Mask)
	}
	// Indices match the Linux /proc/pid/stat ABI. The guest tracks a
	// single runtime counter, so all measured ticks go into utime.
	fields := [53]uint64{
		4: uint64(parent), 5: uint64(e.tgid()), 6: uint64(e.tgid()),
		14: uint64(cpu / clockTick), 18: uint64(20 + e.Nice), 19: uint64(e.Nice), 20: uint64(threads),
		22: e.StartedTicks, 23: size * memory.PageSize, 24: resident, 25: ^uint64(0),
		31: e.Pending, 32: e.Mask, 39: uint64(e.processor()), 41: uint64(e.Policy),
	}
	fields[8] = ^uint64(0)
	if term := e.Terminal; term != nil {
		fields[8] = uint64(term.Foreground)
		if term.ID < 0 {
			fields[7] = uint64(136<<8 | (-term.ID - 1))
		}
	}
	b := fmt.Appendf(nil, "%d (%s) %c", e.ID, comm, state[0])
	for i := 4; i < len(fields); i++ {
		b = append(b, ' ')
		if i == 8 || i == 19 {
			b = strconv.AppendInt(b, int64(fields[i]), 10)
		} else {
			b = strconv.AppendUint(b, fields[i], 10)
		}
	}
	return append(b, '\n')
}
