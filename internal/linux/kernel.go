// Package linux implements the guest process model and Linux system calls.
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
	"github.com/ClarkQAQ/podkit/internal/jitx86"
	"github.com/ClarkQAQ/podkit/internal/memory"
	"github.com/ClarkQAQ/podkit/internal/vfs"
	"github.com/ClarkQAQ/podkit/internal/x86"
	"github.com/ClarkQAQ/podkit/network"
	"github.com/ClarkQAQ/podkit/storage/disk"
)

type Options struct {
	UnprivilegedBPFDisabled uint8
	Platform                string
	Hostname                string
	Network                 *network.Config
	Devices                 *device.Bus
	Disks                   []disk.Device
	MemoryMiB, CPUs         int
	ResidentMemoryBytes     int64
	Interpret               bool
	Trace                   io.Writer
	Commands                map[string]hostcmd.Handler
}
type Kernel struct {
	pageBound     int64
	cadDisabled   bool
	bpfID         uint32
	secretCharges map[uint32]*uint64
	perf          map[uint64]*perfEvent
	filterID      uint64
	listeners     map[uint64]*file
	perfID        uint64
	perfActive    []int
	nsSeq         uint64
	diskUsage     []diskUsage
	log           guestLog
	uts           map[uint64]utsName
	adjust        clockAdjustment
	accounting    *vfs.Node
	aio           map[*memory.Space]map[uint64]*aioContext
	ringWork      map[*file]bool
	keys          keyStore
	queues        map[int]*messageQueue
	queueID       int
	notifiers     map[*file]bool
	moveCookie    uint32
	wallOffset    int64
	domain        string
	queue         []*task
	ready         chan struct{}
	ioBuffer      []byte
	loader        elf.Loader
	translations  jit.Cache
	xjit          *jitx86.Engine
	xprofile      string
	xcache        jitx86.Cache
	parallel      executionPool
	ptys          map[int]*file
	fifos         map[uint64]*stream
	locks         lockTable
	ipc           sysvIPC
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
	Capabilities              uint64 // Initial guest capability sets. No host capabilities are changed.
	NoNewPrivs                bool   // Initial guest PR_SET_NO_NEW_PRIVS state.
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
		defer notifyReady(p.kernel.ready)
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
	SpawnID                                       int // Stable across fork, exec, setsid and reparenting.
	Auxv                                          []byte
	Landlock                                      landlockDomain
	Processor                                     int // last vCPU plus one
	Ptrace                                        *traceState
	PerfCPU                                       int
	MntNS                                         uint64
	UTS                                           uint64
	Restart                                       uint64
	Rseq                                          rseqRegistration
	Root                                          string
	FSGroup                                       int
	RingSubmitted                                 uint64
	ThreadKeyring, ProcessKeyring, SessionKeyring int32
	RequestKeyring                                int32
	IPCWait                                       int
	SemWait                                       uint16
	SemWaitZero                                   bool
	SemGroup                                      int
	LockWait                                      int
	Limits                                        map[uint64][2]uint64
	IOPriority                                    int
	Personality                                   uint32
	FSUID, FSGID                                  *uint32
	UserIDs, GroupIDs                             *savedIDs
	Groups                                        []uint32
	Terminal                                      *terminal
	DetachUntil                                   time.Time
	Pending                                       uint64
	SignalQueue                                   map[int][]signalInfo
	Timers                                        *processTimers
	ChildEvent                                    int
	PGID, SID                                     int
	Children                                      resourceUsage
	MaxRSS                                        uint64
	SleepCPU                                      time.Duration
	MemoryPolicy                                  uint32
	AltStack                                      [3]uint64
	Futexes                                       []futexWait
	FutexResult                                   int64
	PIBoost                                       int32
	RobustList                                    uint64
	Woken                                         bool
	FileGroup                                     int
	VForkChild                                    int
	arm64.CPU
	X86                          *x86.CPU
	X86Call                      uint64
	X86Trace                     *x86TraceCall
	ID, Parent, Group            int
	StartedTicks                 uint64
	CPUTime                      time.Duration
	ExitedCPU                    time.Duration
	Dir, Exe                     string
	Args, Env                    []string
	UID, GID                     uint32
	Nice                         int32
	Policy                       uint32
	Affinity                     []byte
	NoNewPrivs                   bool
	SeccompMode                  uint8
	SeccompFilters               []seccompFilter
	SeccompWait                  *seccompNotification
	KeepCaps                     bool
	EffectiveCaps, PermittedCaps uint64
	Comm                         [16]byte
	Cmd                          Command
	Mask                         uint64
	Actions                      [65][4]uint64
	ClearTID                     uint64
	Umask                        uint32
	ExitCode, Signal             int
	Exited, Stopped              bool
	Until                        time.Time
	LDT                          []byte
}

type task struct {
	faultWait    *userfault
	mmsg         *messageBatch
	opening      *file
	wake         chan struct{}
	streamChange <-chan struct{}
	socketWaits  []*socketWait
	retry        time.Time
	eventWait    bool
	stopWake     func() bool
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
	computing        bool
	failure          error
}

// PrepareJIT overlaps recompilation with archive loading. The caller joins
// the worker before publishing the kernel, including on an open failure.
func PrepareJIT(dir, platform string, cpus int) func(*Kernel) {
	if platform == "linux/amd64" {
		if cpus != 1 && !(cpus == 0 && runtime.GOMAXPROCS(0) == 1) {
			return func(*Kernel) {}
		}
		ready := jitx86.PrepareProfile(dir)
		return func(k *Kernel) {
			e := ready()
			if k == nil || k.CPUs != 1 {
				if e != nil {
					e.Close()
				}
				return
			}
			k.xjit, k.xprofile = e, dir
		}
	}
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
	if cfg.Platform == "" {
		cfg.Platform = "linux/arm64"
	}
	if cfg.Platform != "linux/arm64" && cfg.Platform != "linux/amd64" {
		return nil, fmt.Errorf("unknown guest platform %q", cfg.Platform)
	}
	if cfg.Hostname == "" {
		cfg.Hostname = "podkit"
	}
	if cfg.MemoryMiB == 0 {
		cfg.MemoryMiB = 256
	}
	if cfg.CPUs == 0 {
		cfg.CPUs = runtime.GOMAXPROCS(0)
	}
	if cfg.ResidentMemoryBytes < 0 {
		return nil, errors.New("invalid resident memory limit")
	}
	if cfg.MemoryMiB < 1 || cfg.CPUs < 1 {
		return nil, errors.New("invalid guest CPU count or memory size")
	}
	ctx, cancel := context.WithCancel(ctx)
	k := &Kernel{ptys: map[int]*file{}, Options: cfg, FS: fs, ctx: ctx, cancel: cancel, tasks: map[int]*task{}, started: time.Now()}
	if cfg.ResidentMemoryBytes > 0 {
		k.pageBound = k.residentCount(residentScan{})
		if k.pageBound > cfg.ResidentMemoryBytes/memory.PageSize {
			cancel()
			return nil, ErrMemoryLimit
		}
		fs.SetMemoryAdmission(func(n int64) bool { return k.admitMemory(n, residentScan{fsLocked: true}) })
	}
	k.usage.Busy = make([]time.Duration, k.CPUs)
	k.syncQuotaClock()
	for _, p := range []string{"/proc/net", "/sys/devices/system/cpu", "/dev/shm", "/dev/pts", "/tmp", "/run/host/bin", "/root", "/etc"} {
		if err := fs.MkdirAll(p, 0755); err != nil {
			cancel()
			return nil, err
		}
	}
	if err := fs.Symlink("/proc/self/fd", "/dev/fd"); err != nil && !errors.Is(err, os.ErrExist) {
		cancel()
		return nil, err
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
	k.initLog()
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
	if k.accounting != nil {
		k.accounting.Close()
		k.accounting = nil
	}
	k.parallel.stop()
	k.mu.Unlock()
	k.closeSockets()
	k.wg.Wait()
	k.mu.Lock()
	k.parallel.release()
	k.mu.Unlock()
	k.translations.Close()
	if k.xjit != nil {
		if k.xprofile != "" {
			k.xjit.SaveProfile(k.xprofile)
		}
		k.xjit.Close()
		k.xcache.Close()
	}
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
	stats.collectX86(k.xjit)
	for i, s := range k.parallel.slots {
		if i != 0 {
			stats.collectX86(s.xjit)
		}
	}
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
	t := &task{Kernel: k, ctx: ctx, proc: p, taskState: taskState{ID: id, SpawnID: id, Group: id, Cmd: c, Dir: c.Dir, UID: uid, GID: gid, Umask: 022}, clo: map[int]bool{}, fds: map[int]*file{
		0: {refs: 1, input: in, name: "/dev/stdin", tty: c.PTY}, 1: {refs: 1, output: out, flags: 1, name: "/dev/stdout", tty: c.PTY}, 2: {refs: 1, output: stderr, flags: 1, name: "/dev/stderr", tty: c.PTY}}}
	t.EffectiveCaps, t.PermittedCaps = c.Capabilities, c.Capabilities
	t.NoNewPrivs = c.NoNewPrivs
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
	return t.execFile(name, args, env, nil)
}

func (t *task) execFile(name string, args, env []string, node *vfs.Node) error {
	if len(args) == 0 {
		args = []string{name}
	}
	if fn := t.Commands[path.Base(name)]; node == nil && fn != nil && path.Dir(name) == "/run/host/bin" {
		if !t.landlockExec(name) {
			return os.ErrPermission
		}
		t.releaseSpace()
		t.Args = args
		t.Exe = name
		t.Env = env
		t.hostCommand(fn)
		return nil
	}
	executable := t.fs().Executable
	if len(t.notifiers) != 0 {
		executable = t.fanExecutable
	}
	if t.Root != "" || len(t.Landlock) != 0 {
		name = t.guestPath(name)
		read := executable
		executable = func(s string) ([]byte, uint64, error) {
			root := t.Root
			if root == "" {
				root = "/"
			}
			file, err := t.fs().ResolveAt(root, root, s, true, 0)
			if err != nil {
				return nil, 0, err
			}
			if !t.landlockExec(file) {
				return nil, 0, os.ErrPermission
			}
			return read(file)
		}
	}
	if node != nil {
		if !t.landlockExec(node.Path()) {
			return os.ErrPermission
		}
		read := executable
		executable = func(s string) ([]byte, uint64, error) {
			if s == name {
				return node.Executable()
			}
			return read(s)
		}
	}
	img, err := t.loader.Load(elf.Config{AMD64: t.isX86(), Executable: executable, Path: name, Args: args, Env: env, UID: t.UID, GID: t.GID, MemoryMiB: t.MemoryMiB})
	if err != nil {
		return err
	}
	if !t.admitExec(t, img.Space) {
		img.Space.Release()
		return ErrMemoryLimit
	}
	if !t.Interpret && !t.isX86() && t.engine == nil {
		t.engine, err = t.translations.Engine()
		if err != nil {
			img.Space.Release()
			return err
		}
	} else if t.engine != nil {
		t.engine.Invalidate()
	}
	t.resetSignalHandlers()
	t.Restart = 0
	t.AltStack = [3]uint64{0, 2, 0}
	t.Rseq = rseqRegistration{}
	t.ThreadKeyring, t.ProcessKeyring = 0, 0
	if t.Timers != nil {
		t.Timers.POSIX = nil
	}
	t.releaseSpace()
	t.Space = img.Space
	t.Auxv = img.Auxv
	t.compiled, t.mapped = img.Space.CodeVersion, img.Space.Version
	t.CPU = arm64.CPU{PC: img.PC}
	t.X[31] = img.SP
	if t.isX86() {
		t.ReadExec = true
		t.X86 = &x86.CPU{PKRU: initialPKRU, RIP: img.PC, RFLAGS: 0x202, MXCSR: 0x1f80, FCW: 0x37f}
		t.X86.R[4] = img.SP
	}
	t.unshare(0x400)
	t.Exe = img.Path
	if node == nil && t.Root == "" {
		if n, err := t.fs().Lookup(img.Path, true); err == nil {
			t.Exe = n.Path()
		}
	}
	t.KeepCaps = false
	t.Comm = [16]byte{}
	copy(t.Comm[:15], path.Base(img.Path))
	for _, event := range t.perf {
		if event.PID == t.ID && event.Flags&perfOnExec != 0 {
			event.Flags &^= perfOnExec | perfDisabled
		}
	}
	t.Args = args
	t.Env = env
	for n := range t.clo {
		if t.clo[n] {
			t.closefd(n)
		}
	}
	return nil
}
func (t *task) resetSignalHandlers() {
	for i, action := range t.Actions {
		if action[0] != 1 { // SIG_IGN
			t.Actions[i] = [4]uint64{}
		}
	}
}

func (k *Kernel) start(t *task) {
	t.wake = make(chan struct{}, 1)
	t.stopWake = nil
	t.socketWaits = nil
	t.eventWait = false
	t.computing = false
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
	return t.faultWait != nil || t.Stopped || t.Ptrace != nil && t.Ptrace.Stop != 0 || t.stopHost != nil || t.VForkChild != 0
}

func (t *task) canRun() bool {
	if t.suspended() {
		return false
	}
	if !t.waiting || t.Woken || !t.eventWait && t.retry.IsZero() {
		return true
	}
	if t.Pending != 0 && t.Pending&^t.signalMask() != 0 {
		return true
	}
	// A sibling may submit deferred I/O after this task went to sleep.
	if len(t.ringWork) != 0 || len(t.aio) != 0 && t.pendingAIO() {
		t.retry = earlier(t.retry, time.Now().Add(time.Millisecond))
	}
	if !t.retry.IsZero() && !time.Now().Before(t.retry) {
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

func earlier(a, b time.Time) time.Time {
	if a.IsZero() || !b.IsZero() && b.Before(a) {
		return b
	}
	return a
}

// The scheduler already watches the kernel context. Register a callback only
// for a sleeping task with its own cancellation source.
func (t *task) idleDeadline() time.Time {
	if t.stopWake == nil && t.ctx.Done() != nil && t.ctx.Done() != t.Kernel.ctx.Done() {
		ready := t.Kernel.ready
		t.stopWake = context.AfterFunc(t.ctx, func() { notifyReady(ready) })
	}
	if t.suspended() {
		return t.DetachUntil
	}
	return earlier(t.retry, t.DetachUntil)
}

// The scheduler owns mu until every CPU in a round has returned. Kernel
// operations, including snapshots, only observe completed user-mode rounds.
func (k *Kernel) schedule() {
	var timer *time.Timer
	var deadline time.Time
	cursor, idle, consecutive := 0, 0, 0
	for {
		k.mu.Lock()
		if cursor == len(k.queue) {
			cursor = 0
		}
		t := k.queue[cursor]
		advance := 1
		if !t.Exited {
			if err := k.ctx.Err(); err != nil {
				t.exit(137, 9, err)
			} else if err = t.ctx.Err(); err != nil {
				t.exit(137, 9, err)
			} else if !t.DetachUntil.IsZero() && !time.Now().Before(t.DetachUntil) {
				t.exit(129, 1, context.DeadlineExceeded)
			} else if t.canRun() {
				idle = 0
				if k.CPUs > 1 && cursor+1 < len(k.queue) && !t.waiting && (t.computing || t.Space == k.queue[cursor+1].Space) {
					advance = k.runParallel(cursor)
				}
				if advance == 1 {
					t.streamChange = nil
					wasWaiting := t.waiting
					begin := time.Now()
					before := k.stats.Native + k.stats.Interpreted
					t.tick()
					t.computing = k.stats.Native+k.stats.Interpreted-before >= parallelThreshold
					t.finishTurn(wasWaiting, begin)
				}
			} else {
				if idle == 0 {
					deadline = time.Time{}
				}
				deadline = earlier(deadline, t.idleDeadline())
				idle++
			}
		}
		if t.Exited {
			idle = 0
			for _, event := range k.perf {
				delete(event.Children, t.ID)
			}
			k.queue = slices.Delete(k.queue, cursor, cursor+1)
			advance--
			if len(k.queue) == 0 {
				k.mu.Unlock()
				return
			}
		}
		cursor += advance
		sleep := idle >= len(k.queue)
		k.mu.Unlock()
		consecutive++
		if sleep {
			idle, consecutive = 0, 0
			var timeout <-chan time.Time
			if !deadline.IsZero() {
				delay := time.Until(deadline)
				if timer == nil {
					timer = time.NewTimer(delay)
				} else {
					timer.Reset(delay)
				}
				timeout = timer.C
			}
			select {
			case <-k.ready:
			case <-timeout:
			case <-k.ctx.Done():
			}
			if timeout != nil {
				timer.Stop()
			}
		} else if consecutive >= 128 {
			consecutive = 0
			runtime.Gosched()
		}
	}
}

func (t *task) finishTurn(wasWaiting bool, begin time.Time) {
	end := time.Now()
	t.accountCPU(t, begin, end)
	if len(t.perf) != 0 && !(wasWaiting && t.waiting) {
		t.accountPerf(t, end.Sub(begin))
	}
	if !t.waiting {
		// A failed copyout can complete a timed syscall before its expiry.
		t.Until = time.Time{}
		return
	}
	if !t.eventWait {
		t.retry = end.Add(time.Millisecond)
	}
	t.retry = earlier(t.retry, t.Until)
	if t.mmsg != nil {
		t.retry = earlier(t.retry, t.mmsg.until)
	}
	if t.Timers != nil {
		t.retry = earlier(t.retry, t.timerDeadline())
	}
}

func (t *task) prepareTick() int {
	t.unsubscribeSockets()
	t.eventWait = false
	if t.X86 != nil && t.Space != nil {
		t.UseKeyRights(t.X86.PKRU)
	}
	t.Processor = t.processor() + 1
	if t.Limits != nil {
		t.checkCPULimit()
		if t.Exited {
			return 0
		}
	}
	if t.Rseq.Addr != 0 && !t.resumeRseq() {
		t.fatalSignal(11)
		return 0
	}
	if len(t.aio) != 0 || len(t.ringWork) != 0 {
		t.advanceIO()
	}
	if t.Timers != nil {
		t.checkTimers()
		if t.Exited || t.Stopped {
			return 0
		}
	}
	if t.Pending != 0 {
		t.deliver()
		if t.Exited || t.Stopped {
			return 0
		}
	}
	t.waiting = false
	quantum := 16384 - int(t.effectiveNice())*512
	// Long x86 traces can retire several native windows per scheduling
	// turn. Keep the short first turn for new tasks and I/O-bound work.
	if t.computing && t.isX86() && !t.Interpret {
		quantum *= 4
	}
	return quantum
}

func (t *task) tick() {
	if quantum := t.prepareTick(); quantum != 0 {
		t.runSerial(quantum)
	}
}

func (t *task) runSerial(quantum int) {
	if t.HasSecrets() || t.Traps != nil {
		s := t.Space
		s.FaultAccess = 0
		if s.HasSecrets() {
			s.UserMode = true
			s.UserLockLimit = t.limit(8)[0]
			defer func() { s.UserMode = false }()
		}
	}
	if t.isX86() {
		t.tickX86(quantum)
		return
	}
	for count := 0; count < quantum; {
		if t.engine != nil {
			if t.compiled != t.CodeVersion {
				t.engine.Invalidate()
				t.compiled = t.CodeVersion
			} else if t.mapped != t.Version {
				t.engine.InvalidateMemory()
			}
			n, fallback := t.engine.RunUntilFallback(&t.CPU, t.Space, quantum-count)
			// A direct write fault installs the detached COW page in this
			// engine's TLB. Other threads still observe the version change.
			t.mapped = t.Version
			if n != 0 {
				t.stats.Native += uint64(n)
				count += n
				if !fallback {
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
			t.UserMode = false
			if t.Ptrace != nil && t.traceEnter(pc) {
				return
			}
			num := t.X[8]
			args := [6]uint64(t.X[:6])
			var ret int64
			var blocked bool
			if t.SeccompMode != 0 {
				ret, blocked = t.filterCall(num, t.PC, args)
			}
			if !blocked {
				ret = t.syscall(num, args)
			}
			if t.Space != nil && t.MemoryFault {
				t.MemoryFault = false
				ret = -12
			} else if !blocked && ret == -14 {
				t.handlePageFault(true)
			}
			if t.Trace != nil && !t.waiting {
				fmt.Fprintf(t.Trace, "[%d] %x syscall %d %x = %d\n", t.ID, pc, num, args, ret)
			}
			if t.waiting {
				t.PC = pc
				return
			}
			if t.SeccompWait != nil {
				t.clearSeccompWait()
			}
			if t.Exited {
				return
			}
			if ret != resume {
				t.X[0] = uint64(ret)
			}
			if t.Ptrace != nil {
				t.traceLeave(num, ret)
			}
			return
		}
		sig := 4
		switch {
		case errors.Is(err, arm64.ErrBreakpoint):
			sig = 5
		case errors.Is(err, arm64.ErrFault):
			if t.memoryFailure() || t.handlePageFault(false) {
				return
			}
			sig = 11
		}
		if t.catchFault(sig, pc, signalInfo{Code: 1}) {
			return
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
	t.unsubscribeSockets()
	if t.stopWake != nil {
		t.stopWake()
		t.stopWake = nil
	}
	if t.SeccompWait != nil {
		t.clearSeccompWait()
	}
	if err != nil && (sig == 4 || sig == 7 || sig == 11) {
		t.logMessage(3, "%s[%d]: signal %d pc=%#x address=%#x", path.Base(t.Exe), t.ID, sig, t.PC, t.Fault)
	}
	t.undoSemaphores()
	t.cancelFIFO()
	if t.stopHost != nil {
		t.stopHost()
		t.stopHost = nil
		notifyReady(t.Kernel.ready)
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
		t.wakeFutex(t.ClearTID, false, 1, futexAll)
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
	if t.Group == t.ID && (t.Parent != 0 || t.accounting != nil) {
		t.sampleRSS()
		if t.accounting != nil {
			t.writeAccounting()
		}
		t.notifyParent()
	}
	t.releaseSpace()
	t.releaseNS(t.MntNS)
	t.releaseNS(t.UTS)
	if t.Parent == 0 || t.tasks[t.Parent] == nil || t.Group != t.ID {
		delete(t.tasks, t.ID)
	}
	for id, c := range t.tasks {
		if c.Parent == t.ID {
			c.Parent = 0
			if !c.Exited && c.Ptrace != nil && c.Ptrace.Stop == ptraceExitStop {
				c.finishTraceExit()
				continue
			}
			c.Ptrace = nil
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
	t.cancelPageWait()
	t.LDT = nil
	if t.RobustList != 0 && t.Space != nil {
		t.releaseRobust()
	}
	t.clearFutex()
	t.ClearTID = 0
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
	for addr := range t.ipc.attached[s] {
		t.detachSegment(s, addr)
	}
	t.releaseAIO(s)
	s.Release()
}

func (t *task) block() int64 {
	t.waiting, t.eventWait = true, false
	return 0
}

func (t *task) blockOnEvent() int64 {
	return t.blockOnEventUntil(time.Time{})
}

// A descriptor can become ready before the syscall's own timeout.
func (t *task) blockOnEventUntil(deadline time.Time) int64 {
	t.waiting, t.eventWait, t.retry = true, true, deadline
	return 0
}

func (t *task) clone(flags, sp, ptid, tls, ctid uint64) int64 {
	// CLONE_NEWCGROUP, NEWIPC, NEWUSER, NEWPID, and NEWNET
	// require separate namespaces, which this process model does not provide.
	const namespaces = 0x7a000000
	if flags&namespaces != 0 || flags&cloneMount != 0 && flags&0x200 != 0 {
		return -22
	}
	if flags&0x100 == 0 && !t.PrepareFork() {
		return -12
	}
	c := *t
	c.Restart = 0
	c.SeccompWait = nil
	c.Ptrace = nil
	if flags&cloneClearSighand != 0 {
		c.resetSignalHandlers()
	}
	if flags&cloneMount != 0 {
		c.newMountNS()
	}
	if flags&cloneUTS != 0 {
		c.newUTS()
	}
	c.opening = nil
	c.IPCWait = 0
	c.SemGroup = 0
	if flags&0x40000 != 0 {
		if t.SemGroup == 0 {
			t.SemGroup = t.ID
		}
		c.SemGroup = t.SemGroup
	}
	c.LockWait = 0
	c.ID = t.pid()
	c.StartedTicks = uint64(time.Since(t.started) / clockTick)
	c.CPUTime = 0
	c.ExitedCPU = 0
	c.Children = resourceUsage{}
	c.MaxRSS = 0
	c.ChildEvent = 0
	c.ThreadKeyring = 0
	if flags&0x100 != 0 { // CLONE_VM
		c.Rseq = rseqRegistration{}
	}
	c.PGID, c.SID = t.pgid(), t.sid()
	c.Parent = t.ID
	c.proc = nil
	c.Cmd.DetachID = ""
	c.engine = nil
	c.ClearTID = 0
	c.Pending = 0
	c.SignalQueue = nil
	c.Futexes = nil
	c.PIBoost = 0
	c.RobustList = 0
	c.Woken = false
	if flags&0x10000 == 0 {
		c.Group = c.ID
		c.Limits = maps.Clone(t.Limits)
		c.Timers = nil
		c.ProcessKeyring = 0
	}
	if !c.Interpret && !c.isX86() {
		var err error
		c.engine, err = t.translations.Engine()
		if err != nil {
			return -12
		}
	}
	if flags&0x100 == 0 {
		c.Space = t.Fork()
		if segments := t.ipc.attached[t.Space]; len(segments) != 0 {
			t.ipc.attached[c.Space] = maps.Clone(segments)
		}
	}
	c.FSGroup = 0
	if flags&0x200 != 0 {
		if t.FSGroup == 0 {
			t.FSGroup = c.ID
		}
		c.FSGroup = t.FSGroup
	}
	if flags&0x400 != 0 {
		if t.FileGroup == 0 {
			t.FileGroup = c.ID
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
	if t.X86 != nil {
		cpu := *t.X86
		cpu.R[0] = 0
		if sp != 0 {
			cpu.R[4] = sp
		}
		if flags&0x80000 != 0 {
			cpu.FS = tls
		}
		c.X86 = &cpu
		c.PC = cpu.RIP
	}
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
	c.PerfCPU = 0
	for _, event := range t.perf {
		if event.Flags&perfInherit != 0 && event.PID != -1 && event.matches(t.ID) {
			if event.Children == nil {
				event.Children = make(map[int]bool)
			}
			event.Children[c.ID] = true
		}
	}
	t.start(&c)
	return int64(c.ID)
}

const pipeSize = 65536

type stream struct {
	fifo      *fifo
	source    *os.File
	pipe      bool
	capacity  int
	onInput   func([]byte) (int, error)
	mu        sync.Mutex
	buf       bytes.Buffer
	closed    bool
	wake      chan struct{}
	change    chan struct{}
	scheduler chan<- struct{}
}

func newStream() *stream { return &stream{capacity: pipeSize, wake: make(chan struct{}, 1)} }

// BindStdin leaves the caller's input untouched until the guest reads it.
func BindStdin(p *Process, src *os.File) {
	s := p.Stdin.(*stream)
	s.mu.Lock()
	s.source = src
	s.notify() // The guest may already be waiting for its first read.
	s.mu.Unlock()
}

// Only one host read may be in flight, even when several tasks share fd 0.
// Never block the scheduler or read past the guest's requested byte count.
func (s *stream) readSource(limit int) {
	src := s.source
	s.source = nil
	go func() {
		buf := make([]byte, min(limit, pipeSize))
		n, err := src.Read(buf)
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.closed {
			return
		}
		s.buf.Write(buf[:n])
		if err != nil {
			s.closed = true
		} else {
			s.source = src
		}
		s.notify()
	}()
}

// waitStream subscribes to a change while checking the condition under the
// same lock. Host writers can arrive between the failed read and this call.
func (t *task) waitStream(s *stream, writeSize int) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	ready := s.buf.Len() > 0 || s.source != nil
	if writeSize > 0 {
		free := s.capacity - s.buf.Len()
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
	return t.blockOnEvent()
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
	if s.closed || s.fifo != nil && s.fifo.Readers == 0 {
		return 0, io.ErrClosedPipe
	}
	if s.pipe {
		free := s.capacity - s.buf.Len()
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
	return s.takeTo(len(b), false, func(src []byte) bool {
		copy(b, src)
		return true
	})
}
func (s *stream) takeTo(limit int, nonblocking bool, copyout func([]byte) bool) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.buf.Len() > 0 {
		n := min(limit, s.buf.Len())
		if !copyout(s.buf.Bytes()[:n]) {
			return 0, syscall.EFAULT
		}
		s.buf.Next(n)
		s.changed()
		return n, nil
	}
	if s.closed || s.fifo != nil && s.fifo.Writers == 0 {
		return 0, io.EOF
	}
	if nonblocking && (s.source == nil || stdinEvents(s.source) == 0) {
		return 0, syscall.EAGAIN
	}
	if s.source != nil && limit > 0 {
		s.readSource(limit)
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
