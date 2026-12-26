// Package linux implements the guest process model and Linux arm64 system calls.
package linux

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ClarkQAQ/podkit/device"
	"github.com/ClarkQAQ/podkit/guest/hostcmd"
	"github.com/ClarkQAQ/podkit/internal/arm64"
	"github.com/ClarkQAQ/podkit/internal/elf"
	"github.com/ClarkQAQ/podkit/internal/jit"
	"github.com/ClarkQAQ/podkit/internal/memory"
	"github.com/ClarkQAQ/podkit/internal/vfs"
	"github.com/ClarkQAQ/podkit/network"
	"github.com/ClarkQAQ/podkit/storage/disk"
)

type Options struct {
	Hostname        string
	Network         *network.Config
	Devices         *device.Bus
	Disks           []disk.Device
	MemoryMiB, CPUs int
	Interpret       bool
	Trace           io.Writer
	Commands        map[string]hostcmd.Handler
}
type Kernel struct {
	queue        []*task
	ready        chan struct{}
	ioBuffer     []byte
	loader       elf.Loader
	translations jit.Cache
	ptys         map[int]*file
	sockets
	Options
	FS      *vfs.FS
	mu      sync.Mutex
	ctx     context.Context
	cancel  context.CancelFunc
	tasks   map[int]*task
	next    int
	started time.Time
	usage   cpuUsage
	stats   Stats
	wg      sync.WaitGroup
}
type Stats struct{ Native, Interpreted, Blocks, Compiled, CompileNanos uint64 }
type Command struct {
	Path                      string
	Args                      []string
	Env                       map[string]string
	Dir, User, Term, DetachID string
	PTY                       bool
	MergeStderr               bool // Send fd 2 to stdout in guest write order. Stderr reads EOF.
	Rows, Cols                uint16
	DetachTimeout             time.Duration
}
type Exit struct{ ExitCode, Signal int }
type Process struct {
	Stdin          io.WriteCloser
	Stdout, Stderr io.Reader
	PID            uint32
	SessionID      string
	done           chan struct{}
	end            Exit
	err            error
	kernel         *Kernel
}

func (p *Process) Wait() (Exit, error) { <-p.done; return p.end, p.err }

func (p *Process) Resize(cols, rows uint16) error {
	p.kernel.mu.Lock()
	defer p.kernel.mu.Unlock()
	if t := p.kernel.tasks[int(p.PID)]; t != nil {
		t.resize(cols, rows)
		return nil
	}
	return io.ErrClosedPipe
}
func (p *Process) Signal(name string) error {
	sig := map[string]int{"HUP": 1, "INT": 2, "QUIT": 3, "KILL": 9, "USR1": 10, "USR2": 12, "PIPE": 13, "TERM": 15, "CONT": 18, "STOP": 19, "WINCH": 28}[strings.TrimPrefix(strings.ToUpper(name), "SIG")]
	if sig == 0 {
		return fmt.Errorf("unknown signal %q", name)
	}
	p.kernel.mu.Lock()
	defer p.kernel.mu.Unlock()
	if t := p.kernel.tasks[int(p.PID)]; t != nil {
		if t.stopHost != nil {
			t.exit(128+sig, sig, nil)
			return nil
		}
		t.signal(sig)
		return nil
	}
	return io.ErrClosedPipe
}

type taskState struct {
	Terminal    *terminal
	DetachUntil time.Time
	Pending     uint64
	SignalQueue map[int][]signalInfo
	RealTimer   *intervalTimer
	AltStack    [3]uint64
	Futex       uint64
	FutexMask   uint32
	Woken       bool
	FileGroup   int
	VForkChild  int
	arm64.CPU
	ID, Parent, Group int
	StartedTicks      uint64
	CPUTime           time.Duration
	ExitedCPU         time.Duration
	Dir, Exe          string
	Args, Env         []string
	UID, GID          uint32
	Nice              int32
	Policy            uint32
	Affinity          []byte
	NoNewPrivs        bool
	KeepCaps          bool
	Comm              [16]byte
	Cmd               Command
	Mask              uint64
	Actions           [65][4]uint64
	ClearTID          uint64
	Umask             uint32
	ExitCode, Signal  int
	Exited, Stopped   bool
	Until             time.Time
}

type task struct {
	wake         chan struct{}
	streamChange <-chan struct{}
	retry        time.Time
	stopHost     context.CancelFunc
	*Kernel
	*memory.Space
	taskState
	fds              map[int]*file
	clo              map[int]bool
	engine           *jit.Engine
	compiled, mapped uint64
	proc             *Process
	ctx              context.Context
	waiting          bool
	failure          error
}

// PrepareJIT overlaps recompilation with archive loading. The caller joins
// the worker before publishing the kernel, including on an open failure.
func PrepareJIT(dir string) func(*Kernel) {
	ready := jit.PrepareCache(dir)
	return func(k *Kernel) {
		cache := ready()
		if k == nil {
			cache.Close()
			return
		}
		k.translations = cache
		k.stats.Compiled, k.stats.CompileNanos = cache.Prepared()
	}
}

// UTSNameLen excludes the terminating NUL in each field of struct utsname.
const UTSNameLen = 64

func ValidateHostname(name string) error {
	if len(name) > UTSNameLen {
		return fmt.Errorf("hostname exceeds %d bytes", UTSNameLen)
	}
	if strings.ContainsAny(name, "\x00\r\n") {
		return errors.New("hostname contains a NUL or line break")
	}
	return nil
}

func New(ctx context.Context, fs *vfs.FS, cfg Options) (*Kernel, error) {
	if err := ValidateHostname(cfg.Hostname); err != nil {
		return nil, err
	}
	if cfg.Hostname == "" {
		cfg.Hostname = "podkit"
	}
	if cfg.MemoryMiB == 0 {
		cfg.MemoryMiB = 256
	}
	if cfg.CPUs == 0 {
		cfg.CPUs = 1
	}
	if cfg.MemoryMiB < 1 || cfg.CPUs < 1 {
		return nil, errors.New("invalid guest CPU count or memory size")
	}
	ctx, cancel := context.WithCancel(ctx)
	k := &Kernel{ptys: map[int]*file{}, Options: cfg, FS: fs, ctx: ctx, cancel: cancel, tasks: map[int]*task{}, started: time.Now()}
	k.usage.Busy = make([]time.Duration, k.CPUs)
	for _, p := range []string{"/proc/net", "/sys/devices/system/cpu", "/dev/shm", "/dev/pts", "/tmp", "/run/host/bin", "/root", "/etc"} {
		if err := fs.MkdirAll(p, 0755); err != nil {
			cancel()
			return nil, err
		}
	}
	for _, name := range []string{"ptmx", "null", "zero", "random", "urandom", "tty", "console", "stdin", "stdout", "stderr"} {
		p := "/dev/" + name
		if _, err := fs.Lookup(p, true); err != nil {
			if err := fs.Mknod(p, 0020666); err != nil {
				cancel()
				return nil, err
			}
		}
	}
	if err := k.SetCommands(cfg.Commands); err != nil {
		cancel()
		return nil, err
	}
	for i := range k.Disks {
		if err := fs.Mknod(fmt.Sprintf("/dev/vd%c", 'a'+i), 0060660); err != nil && !errors.Is(err, os.ErrExist) {
			cancel()
			return nil, err
		}
	}
	if err := k.initSockets(); err != nil {
		cancel()
		return nil, err
	}
	return k, nil
}
func (k *Kernel) SetCommands(cmds map[string]hostcmd.Handler) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	for name, fn := range cmds {
		if fn == nil || name == "" || strings.Contains(name, "/") || name == "." || name == ".." {
			return fmt.Errorf("invalid command %q", name)
		}
	}
	var added []string
	for name := range cmds {
		if k.Commands[name] != nil {
			if _, e := k.FS.Lookup("/run/host/bin/"+name, true); e == nil {
				continue
			}
		}
		if err := k.FS.WriteFile("/run/host/bin/"+name, nil, 0755); err != nil {
			for _, n := range added {
				k.FS.Remove("/run/host/bin/"+n, false)
			}
			return err
		}
		added = append(added, name)
	}
	for name := range k.Commands {
		if cmds[name] == nil {
			k.FS.Remove("/run/host/bin/"+name, false)
		}
	}
	k.Commands = maps.Clone(cmds)
	return nil
}

func (k *Kernel) Close() error {
	k.cancel()
	k.mu.Lock()
	for _, t := range k.tasks {
		if !t.Exited {
			t.exit(137, 9, k.ctx.Err())
		}
	}
	k.mu.Unlock()
	k.closeSockets()
	k.wg.Wait()
	k.translations.Close()
	return k.FS.Close()
}
func (s *Stats) collect(engine *jit.Engine) {
	if engine != nil {
		blocks, compiled, nanos := engine.Stats()
		s.Blocks += blocks
		s.Compiled += compiled
		s.CompileNanos += nanos
	}
}
func (k *Kernel) Stats() Stats {
	k.mu.Lock()
	defer k.mu.Unlock()
	stats := k.stats
	for _, t := range k.tasks {
		stats.collect(t.engine)
	}
	return stats
}
func (k *Kernel) MemoryLock() sync.Locker { return &k.mu }
func (k *Kernel) pid() int                { k.next++; return k.next }

func (k *Kernel) credentials(user, group string) (uid, gid uint32, home string, err error) {
	home = "/root"
	if user != "root" && user != "0" {
		home = "/"
		n, parseErr := strconv.ParseUint(user, 10, 32)
		uid, gid = uint32(n), uint32(n)
		db, _ := k.FS.ReadFile("/etc/passwd")
		for line := range strings.SplitSeq(string(db), "\n") {
			f := strings.Split(line, ":")
			if len(f) < 6 || f[0] != user && f[2] != user {
				continue
			}
			u, e := strconv.ParseUint(f[2], 10, 32)
			g, e2 := strconv.ParseUint(f[3], 10, 32)
			if e != nil || e2 != nil {
				continue
			}
			uid, gid, home = uint32(u), uint32(g), f[5]
			parseErr = nil
			break
		}
		if parseErr != nil {
			return 0, 0, "", fmt.Errorf("unknown user %q", user)
		}
	}
	if group == "" {
		return uid, gid, home, nil
	}
	if n, e := strconv.ParseUint(group, 10, 32); e == nil {
		return uid, uint32(n), home, nil
	}
	db, _ := k.FS.ReadFile("/etc/group")
	for line := range strings.SplitSeq(string(db), "\n") {
		f := strings.Split(line, ":")
		if len(f) >= 3 && f[0] == group {
			if n, e := strconv.ParseUint(f[2], 10, 32); e == nil {
				return uid, uint32(n), home, nil
			}
		}
	}
	return 0, 0, "", fmt.Errorf("unknown group %q", group)
}

func (k *Kernel) Spawn(ctx context.Context, c Command) (*Process, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.ctx.Err(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.Path == "" {
		return nil, errors.New("missing ELF path")
	}
	if c.DetachID != "" {
		for _, t := range k.tasks {
			if !t.Exited && t.Cmd.DetachID == c.DetachID {
				return nil, errors.New("terminal session already exists")
			}
		}
	}
	if c.Dir == "" {
		c.Dir = "/"
	}
	wd, err := k.FS.Lookup(c.Dir, true)
	if err != nil {
		return nil, fmt.Errorf("working directory %q: %w", c.Dir, err)
	}
	if !wd.IsDir() {
		return nil, fmt.Errorf("working directory %q: %w", c.Dir, syscall.ENOTDIR)
	}
	c.Dir = wd.Path()
	if c.Rows == 0 {
		c.Rows = 24
	}
	if c.Cols == 0 {
		c.Cols = 80
	}
	if c.Term == "" {
		c.Term = "xterm-256color"
	}
	if c.User == "" {
		c.User = "root"
	}
	user, group, _ := strings.Cut(c.User, ":")
	uid, gid, home, err := k.credentials(user, group)
	if err != nil {
		return nil, err
	}
	id := k.pid()
	in, out, stderr := newStream(), newStream(), newStream()
	p := &Process{Stdin: in, Stdout: out, Stderr: stderr, PID: uint32(id), SessionID: c.DetachID, done: make(chan struct{}), kernel: k}
	t := &task{Kernel: k, ctx: ctx, proc: p, taskState: taskState{ID: id, Group: id, Cmd: c, Dir: c.Dir, UID: uid, GID: gid, Umask: 022}, clo: map[int]bool{}, fds: map[int]*file{
		0: {refs: 1, input: in, name: "/dev/stdin", tty: c.PTY}, 1: {refs: 1, output: out, flags: 1, name: "/dev/stdout", tty: c.PTY}, 2: {refs: 1, output: stderr, flags: 1, name: "/dev/stderr", tty: c.PTY}}}
	if c.MergeStderr {
		t.closefd(2)
		t.addfd(t.fds[1], 2, false)
	}
	if c.PTY {
		t.Terminal = newTerminal(id, c)
		t.connectTerminal()
	}
	env := map[string]string{
		"PATH":     "/run/host/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOSTNAME": k.Hostname,
		"HOME":     home,
		"USER":     user,
		"TERM":     c.Term,
		"PWD":      c.Dir,
		"LANG":     "C.UTF-8",
	}
	maps.Copy(env, c.Env)
	for _, key := range slices.Sorted(maps.Keys(env)) {
		t.Env = append(t.Env, key+"="+env[key])
	}
	exe := t.abs(c.Path)
	if !strings.Contains(c.Path, "/") {
		for part := range strings.SplitSeq(env["PATH"], ":") {
			s := path.Join(part, c.Path)
			if n, err := k.FS.Lookup(s, true); err == nil && !n.IsDir() {
				exe = s
				break
			}
		}
	}
	if err := t.exec(exe, append([]string{c.Path}, c.Args...), t.Env); err != nil {
		return nil, fmt.Errorf("exec %s: %w", exe, err)
	}
	t.StartedTicks = uint64(time.Since(k.started) / clockTick)
	k.start(t)
	return p, nil
}

func (t *task) abs(s string) string {
	if path.IsAbs(s) {
		return s
	}
	return strings.TrimSuffix(t.Dir, "/") + "/" + s
}
func (t *task) exec(name string, args, env []string) error {
	if len(args) == 0 {
		args = []string{name}
	}
	if fn := t.Commands[path.Base(name)]; fn != nil && path.Dir(name) == "/run/host/bin" {
		t.releaseSpace()
		t.Args = args
		t.Exe = name
		t.Env = env
		t.hostCommand(fn)
		return nil
	}
	img, err := t.loader.Load(elf.Config{Executable: t.FS.Executable, Path: name, Args: args, Env: env, UID: t.UID, GID: t.GID, MemoryMiB: t.MemoryMiB})
	if err != nil {
		return err
	}
	if !t.Interpret && t.engine == nil {
		t.engine, err = t.translations.Engine()
		if err != nil {
			img.Space.Release()
			return err
		}
	} else if t.engine != nil {
		t.engine.Invalidate()
	}
	for i, a := range t.Actions {
		if a[0] != 1 {
			t.Actions[i] = [4]uint64{}
		}
	}
	t.AltStack = [3]uint64{0, 2, 0}
	t.releaseSpace()
	t.Space = img.Space
	t.compiled, t.mapped = img.Space.CodeVersion, img.Space.Version
	t.CPU = arm64.CPU{PC: img.PC}
	t.X[31] = img.SP
	t.Exe = img.Path
	t.KeepCaps = false
	t.Comm = [16]byte{}
	copy(t.Comm[:15], path.Base(img.Path))
	t.Args = args
	t.Env = env
	for n := range t.clo {
		if t.clo[n] {
			t.closefd(n)
		}
	}
	return nil
}
func (k *Kernel) start(t *task) {
	t.wake = make(chan struct{}, 1)
	t.streamChange = nil
	t.retry = time.Time{}
	k.tasks[t.ID] = t
	k.queue = append(k.queue, t)
	if len(k.queue) == 1 {
		k.ready = make(chan struct{}, 1)
		k.wg.Go(k.schedule)
	} else {
		notifyReady(k.ready)
	}
}

func notifyReady(ch chan<- struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (t *task) suspended() bool {
	return t.Stopped || t.stopHost != nil || t.VForkChild != 0
}

func (t *task) canRun() bool {
	if t.suspended() {
		return false
	}
	if !t.waiting || t.Woken || !time.Now().Before(t.retry) {
		return true
	}
	select {
	case <-t.wake:
	case <-t.streamChange:
	default:
		return false
	}
	return true
}

// All guest execution is serialized under mu. One worker rotates tasks at
// syscall and quantum boundaries, releasing mu between turns.
func (k *Kernel) schedule() {
	var timer *time.Timer
	cursor, idle, consecutive := 0, 0, 0
	for {
		k.mu.Lock()
		if cursor == len(k.queue) {
			cursor = 0
		}
		t := k.queue[cursor]
		if !t.Exited {
			if err := k.ctx.Err(); err != nil {
				t.exit(137, 9, err)
			} else if err = t.ctx.Err(); err != nil {
				t.exit(137, 9, err)
			} else if !t.DetachUntil.IsZero() && !time.Now().Before(t.DetachUntil) {
				t.exit(129, 1, context.DeadlineExceeded)
			} else if t.canRun() {
				idle = 0
				t.streamChange = nil
				begin := time.Now()
				t.tick()
				k.accountCPU(t, begin, time.Now())
				if t.waiting {
					t.retry = time.Now().Add(time.Millisecond)
				}
			} else {
				idle++
			}
		}
		if t.Exited {
			idle = 0
			k.queue = slices.Delete(k.queue, cursor, cursor+1)
			if len(k.queue) == 0 {
				k.mu.Unlock()
				return
			}
		} else {
			cursor++
		}
		sleep := idle >= len(k.queue)
		k.mu.Unlock()
		consecutive++
		if sleep {
			idle, consecutive = 0, 0
			if timer == nil {
				timer = time.NewTimer(time.Millisecond)
			} else {
				timer.Reset(time.Millisecond)
			}
			select {
			case <-k.ready:
			case <-timer.C:
			case <-k.ctx.Done():
			}
			timer.Stop()
		} else if consecutive >= 128 {
			consecutive = 0
			runtime.Gosched()
		}
	}
}

func (t *task) tick() {
	if t.RealTimer != nil && t.RealTimer.Deadline != 0 {
		t.checkAlarm()
	}
	if t.Pending != 0 {
		t.deliver()
		if t.Exited {
			return
		}
	}
	t.waiting = false
	quantum := 16384
	if t.Policy == 5 { // SCHED_IDLE
		quantum = 512
	} else if t.Nice != 0 {
		quantum -= int(t.Nice) * 512
	}
	for count := 0; count < quantum; {
		if t.engine != nil {
			if t.compiled != t.CodeVersion {
				t.engine.Invalidate()
				t.compiled = t.CodeVersion
			} else if t.mapped != t.Version {
				t.engine.InvalidateMemory()
			}
			n := t.engine.RunBudget(&t.CPU, t.Space, quantum-count)
			// A direct write fault installs the detached COW page in this
			// engine's TLB. Other threads still observe the version change.
			t.mapped = t.Version
			if n != 0 {
				t.stats.Native += uint64(n)
				count += n
				if count >= quantum || t.engine.ColdCode() == nil {
					continue
				}
			}
		}
		pc := t.PC
		var op uint32
		var err error
		if t.engine.ColdCode() != nil {
			var n int
			pc, op, n, err = t.engine.RunCold(&t.CPU, t.Space, quantum-count)
			count += n
			t.stats.Interpreted += uint64(n)
		} else {
			var ok bool
			op, ok = t.Fetch(pc)
			err = arm64.ErrFault
			if ok {
				err = t.Step(op, t.Space)
			}
			count++
			t.stats.Interpreted++
		}
		if err == nil {
			continue
		}
		if errors.Is(err, arm64.ErrSyscall) {
			num := t.X[8]
			args := [6]uint64(t.X[:6])
			ret := t.syscall(num, args)
			if t.Trace != nil && !t.waiting {
				fmt.Fprintf(t.Trace, "[%d] %x syscall %d %x = %d\n", t.ID, pc, num, args, ret)
			}
			if t.waiting {
				t.PC = pc
				return
			}
			if t.Exited || t.Stopped {
				return
			}
			if ret != resume {
				t.X[0] = uint64(ret)
			}
			return
		}
		sig := 4
		if errors.Is(err, arm64.ErrFault) {
			sig = 11
		}
		t.exit(128+sig, sig, fmt.Errorf("%s: %w at pc=%#x opcode=%08x address=%#x", t.Exe, err, pc, op, t.Fault))
		return
	}
}
func (t *task) exit(code, sig int, err error) {
	if t.Exited {
		return
	}
	t.Exited = true
	if t.stopHost != nil {
		t.stopHost()
		t.stopHost = nil
	}
	t.ExitCode = code
	t.Signal = sig
	t.failure = err
	if leader := t.tasks[t.Group]; leader != nil && leader != t {
		leader.ExitedCPU += t.CPUTime
	}
	if err != nil && t.Trace != nil {
		fmt.Fprintf(t.Trace, "[%d] %v\n", t.ID, err)
	}
	if t.ClearTID != 0 && t.Space != nil {
		t.Put32(t.ClearTID, 0)
		t.futex(t.ClearTID, 1, 1, 0, 0)
	}
	if t.engine != nil {
		t.stats.collect(t.engine)
		t.engine.Close()
		t.engine = nil
	}
	release := true
	if t.FileGroup != 0 {
		for _, c := range t.tasks {
			if c != t && !c.Exited && t.FileGroup == c.FileGroup {
				release = false
				break
			}
		}
	}
	if release {
		for fd := range t.fds {
			t.closefd(fd)
		}
	}
	t.fds = nil
	t.clo = nil
	if p := t.proc; p != nil {
		p.end = Exit{code, sig}
		p.err = err
		close(p.done)
	}
	t.releaseSpace()
	if parent := t.tasks[t.Parent]; parent != nil && t.Group == t.ID {
		info := signalInfo{PID: uint32(t.ID), UID: t.UID, Code: 1, Status: uint32(code)}
		if sig != 0 {
			info.Code, info.Status = 2, uint32(sig)
		}
		parent.queueSignal(17, info)
		if parent.waiting {
			notifyReady(parent.wake)
			notifyReady(parent.Kernel.ready)
		}
	}
	if t.Parent == 0 || t.tasks[t.Parent] == nil || t.Group != t.ID {
		delete(t.tasks, t.ID)
	}
	for id, c := range t.tasks {
		if c.Parent == t.ID {
			c.Parent = 0
			if err == nil {
				c.ctx = t.Kernel.ctx
			}
			if c.Exited {
				delete(t.tasks, id)
			}
		}
	}
}
func (t *task) releaseSpace() {
	// A vfork child may use its parent's stack until exec or exit.
	if parent := t.tasks[t.Parent]; parent != nil && parent.VForkChild == t.ID {
		parent.VForkChild = 0
	}
	s := t.Space
	if s == nil {
		return
	}
	t.Space = nil
	for _, peer := range t.tasks {
		if peer.Space == s {
			return // CLONE_VM
		}
	}
	s.Release()
}

func (t *task) block() int64 { t.waiting = true; return 0 }
func (t *task) clone(flags, sp, ptid, tls, ctid uint64) int64 {
	// CLONE_NEWCGROUP, NEWUTS, NEWIPC, NEWUSER, NEWPID, NEWNET and NEWNS
	// require separate namespaces, which this process model does not provide.
	const namespaces = 0x7e020000
	if flags&namespaces != 0 {
		return -22
	}
	c := *t
	c.ID = t.pid()
	c.StartedTicks = uint64(time.Since(t.started) / clockTick)
	c.CPUTime = 0
	c.ExitedCPU = 0
	c.Parent = t.ID
	c.proc = nil
	c.Cmd.DetachID = ""
	c.engine = nil
	c.ClearTID = 0
	c.Pending = 0
	c.SignalQueue = nil
	c.Futex = 0
	c.Woken = false
	if flags&0x10000 == 0 {
		c.Group = c.ID
		c.RealTimer = nil
	}
	if !c.Interpret {
		var err error
		c.engine, err = t.translations.Engine()
		if err != nil {
			return -12
		}
	}
	if flags&0x100 == 0 {
		c.Space = t.Fork()
	}
	if flags&0x400 != 0 {
		if t.FileGroup == 0 {
			t.FileGroup = t.ID
		}
		c.FileGroup = t.FileGroup
	} else {
		c.FileGroup = 0
		c.clo = maps.Clone(t.clo)
		c.fds = maps.Clone(t.fds)
		for _, f := range c.fds {
			f.refs++
		}
	}
	if sp != 0 {
		c.X[31] = sp
	}
	c.X[0] = 0
	if flags&0x80000 != 0 {
		c.TLS = tls
	}
	if flags&0x100000 != 0 {
		t.Put32(ptid, uint32(c.ID))
	}
	if flags&0x1000000 != 0 {
		c.Put32(ctid, uint32(c.ID))
	}
	if flags&0x200000 != 0 {
		c.ClearTID = ctid
	}
	if flags&0x4000 != 0 { // CLONE_VFORK
		t.VForkChild = c.ID
	}
	t.start(&c)
	return int64(c.ID)
}

const pipeSize = 65536

type stream struct {
	pipe      bool
	onInput   func([]byte) (int, error)
	mu        sync.Mutex
	buf       bytes.Buffer
	closed    bool
	wake      chan struct{}
	change    chan struct{}
	scheduler chan<- struct{}
}

func newStream() *stream { return &stream{wake: make(chan struct{}, 1)} }

// waitStream subscribes to a change while checking the condition under the
// same lock. Host writers can arrive between the failed read and this call.
func (t *task) waitStream(s *stream, writeSize int) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	ready := s.buf.Len() > 0
	if writeSize > 0 {
		free := pipeSize - s.buf.Len()
		ready = free > 0 && (writeSize > 4096 || free >= writeSize)
	}
	if ready || s.closed {
		notifyReady(t.wake)
	} else {
		if s.change == nil {
			s.change = make(chan struct{})
		}
		t.streamChange = s.change
		s.scheduler = t.Kernel.ready
	}
	return t.block()
}

func (s *stream) changed() {
	if s.change != nil {
		close(s.change)
		notifyReady(s.scheduler)
		s.scheduler = nil
		s.change = nil
	}
}
func (s *stream) notify() {
	s.changed()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}
func (s *stream) Write(b []byte) (int, error) {
	if s.onInput != nil {
		return s.onInput(b)
	}
	return s.write(b)
}
func (s *stream) write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, io.ErrClosedPipe
	}
	if s.pipe {
		free := pipeSize - s.buf.Len()
		if free == 0 || len(b) <= 4096 && free < len(b) {
			return 0, syscall.EAGAIN
		}
		b = b[:min(free, len(b))]
	}
	n, _ := s.buf.Write(b)
	s.notify()
	return n, nil
}
func (s *stream) take(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.buf.Len() > 0 {
		s.changed()
		return s.buf.Read(b)
	}
	if s.closed {
		return 0, io.EOF
	}
	return 0, nil
}
func (s *stream) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	for {
		n, e := s.take(b)
		if n > 0 || e != nil {
			return n, e
		}
		<-s.wake
	}
}
func (s *stream) Close() error { s.mu.Lock(); s.closed = true; s.notify(); s.mu.Unlock(); return nil }
func (s *stream) ready() bool  { s.mu.Lock(); defer s.mu.Unlock(); return s.closed || s.buf.Len() > 0 }
