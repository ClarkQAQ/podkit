// The same Linux ELF is run on the reference machine and in PodKit.
package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/ClarkQAQ/podkit/tools/abi/internal/report"
	"golang.org/x/sys/unix"
)

type checks map[string]report.Result

// Preserve the numeric errno, including unexpected success. Never compare
// file descriptor numbers, pointer values or PID allocations across machines.
func (c checks) record(name string, value any, err error) bool {
	if _, ok := c[name]; ok && strings.HasPrefix(name, "sys.") {
		panic("duplicate syscall observation " + name)
	}
	var r report.Result
	if err != nil {
		var errno syscall.Errno
		if !errors.As(err, &errno) {
			panic(fmt.Errorf("%s: %w", name, err))
		}
		r.Errno = int(errno)
	} else if value != nil {
		r.Value = fmt.Sprint(value)
	}
	c[name] = r
	return err == nil
}

func (c checks) identity() {
	var u unix.Utsname
	if c.record("kernel.uname", nil, unix.Uname(&u)) {
		release := unix.ByteSliceToString(u.Release[:])
		c.record("kernel.sysname", unix.ByteSliceToString(u.Sysname[:]), nil)
		c.record("kernel.machine", unix.ByteSliceToString(u.Machine[:]), nil)
		c.record("kernel.release", release, nil)
		c.record("context.kernel_build", unix.ByteSliceToString(u.Version[:]), nil)
		raw, err := os.ReadFile("/proc/sys/kernel/osrelease")
		c.record("kernel.proc_release", strings.TrimSpace(string(raw)), err)
		raw, err = os.ReadFile("/proc/sys/kernel/ostype")
		c.record("kernel.proc_ostype", strings.TrimSpace(string(raw)), err)
		raw, err = os.ReadFile("/proc/sys/kernel/version")
		c.record("kernel.proc_build_matches", strings.TrimSpace(string(raw)) == unix.ByteSliceToString(u.Version[:]), err)
		raw, err = os.ReadFile("/proc/sys/kernel/unprivileged_bpf_disabled")
		c.record("context.unprivileged_bpf_disabled", strings.TrimSpace(string(raw)), err)
		raw, err = os.ReadFile("/proc/version")
		c.record("kernel.proc_version_matches", strings.HasPrefix(string(raw), "Linux version "+release+" "), err)
	}
	c.record("context.page_size", os.Getpagesize(), nil)
	var affinity unix.CPUSet
	if c.record("identity.sched_getaffinity", nil, unix.SchedGetaffinity(0, &affinity)) {
		c.record("context.allowed_cpus", affinity.Count(), nil)
	}
	c.record("context.uid", unix.Getuid(), nil)
	c.record("context.euid", unix.Geteuid(), nil)
	c.record("context.gid", unix.Getgid(), nil)
	c.record("context.egid", unix.Getegid(), nil)
	ruid, euid, suid := unix.Getresuid()
	rgid, egid, sgid := unix.Getresgid()
	c.record("identity.resuid_consistent", ruid == unix.Getuid() && euid == unix.Geteuid(), nil)
	c.record("identity.resgid_consistent", rgid == unix.Getgid() && egid == unix.Getegid(), nil)
	c.record("context.saved_uid", suid, nil)
	c.record("context.saved_gid", sgid, nil)
	groups, err := unix.Getgroups()
	c.record("context.groups", groups, err)
	nnp, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
	c.record("context.no_new_privs", nnp, err)
	status, err := os.ReadFile("/proc/self/status")
	if c.record("identity.proc_status", nil, err) {
		for _, key := range []string{"CapEff", "Seccomp", "NoNewPrivs"} {
			c.record("context.status."+key, "absent", nil)
		}
		for _, line := range strings.Split(string(status), "\n") {
			key, value, _ := strings.Cut(line, ":")
			switch key {
			case "CapEff", "Seccomp", "NoNewPrivs":
				c.record("context.status."+key, strings.TrimSpace(value), nil)
			}
		}
	}
	for _, ns := range []string{"mnt", "user", "pid", "net"} {
		target, err := os.Readlink("/proc/self/ns/" + ns)
		c.record("identity.namespace."+ns, strings.HasPrefix(target, ns+":[") && strings.HasSuffix(target, "]"), err)
	}
}

func (c checks) files(dir string) {
	d, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if !c.record("file.open_dir", nil, err) {
		return
	}
	defer unix.Close(d)
	open := func(name, path string, flags int) {
		fd, err := unix.Openat(d, path, flags, 0600)
		if c.record(name, nil, err) {
			unix.Close(fd)
		}
	}
	open("file.open_missing", "missing", unix.O_RDONLY)
	fd, err := unix.Openat(d, "data", unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC, 0600)
	if !c.record("file.create", nil, err) {
		return
	}
	defer unix.Close(fd)
	open("file.exclusive_collision", "data", unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY)
	open("file.not_directory", "data", unix.O_DIRECTORY)
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	c.record("file.cloexec", flags&unix.FD_CLOEXEC != 0, err)
	c.record("file.chmod", nil, unix.Fchmod(fd, 0640))
	n, err := unix.Pwrite(fd, []byte("abi"), 2)
	c.record("file.pwrite", n, err)
	var cache unix.Cachestat_t
	c.record("file.cachestat", nil, unix.Cachestat(uint(fd), &unix.CachestatRange{Len: 5}, &cache, 0))
	pos, err := unix.Seek(fd, 0, unix.SEEK_CUR)
	c.record("file.offset_after_pwrite", pos, err)
	c.record("file.link", nil, unix.Linkat(d, "data", d, "alias", 0))
	var st unix.Stat_t
	if c.record("file.fstat", nil, unix.Fstat(fd, &st)) {
		c.record("file.mode", fmt.Sprintf("%o", st.Mode), nil)
		c.record("file.size", st.Size, nil)
		c.record("file.links", st.Nlink, nil)
		c.record("file.owner_matches", st.Uid == uint32(unix.Geteuid()), nil)
	}
	var sx unix.Statx_t
	if c.record("file.statx", nil, unix.Statx(d, "data", 0, unix.STATX_BASIC_STATS, &sx)) {
		c.record("file.statx_mode", fmt.Sprintf("%o", sx.Mode), nil)
		c.record("file.statx_size", sx.Size, nil)
	}
	c.record("file.rename_noreplace", nil, unix.Renameat2(d, "data", d, "alias", unix.RENAME_NOREPLACE))
	beneath, err := unix.Openat2(d, "..", &unix.OpenHow{Flags: unix.O_DIRECTORY, Resolve: unix.RESOLVE_BENEATH})
	if c.record("file.openat2_beneath", nil, err) {
		unix.Close(beneath)
	}
	c.record("file.unlink_alias", nil, unix.Unlinkat(d, "alias", 0))
	c.record("file.unlink", nil, unix.Unlinkat(d, "data", 0))
	var buf [8]byte
	n, err = unix.Pread(fd, buf[:], 0)
	if c.record("file.pread_unlinked", n, err) {
		c.record("file.contents", fmt.Sprintf("%x", buf[:n]), nil)
	}
}

func (c checks) threads() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	pid, tid := unix.Getpid(), unix.Gettid()
	ids := make(chan [2]int)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		ids <- [2]int{unix.Getpid(), unix.Gettid()}
	}()
	other := <-ids
	c.record("thread.same_pid", pid > 0 && pid == other[0], nil)
	c.record("thread.distinct_tid", tid > 0 && other[1] > 0 && tid != other[1], nil)
	c.record("signal.probe_thread", nil, unix.Tgkill(pid, tid, 0))
	fd, err := unix.PidfdOpen(pid, 0)
	if c.record("thread.pidfd_open", nil, err) {
		c.record("signal.pidfd_probe", nil, unix.PidfdSendSignal(fd, 0, nil, 0))
		unix.Close(fd)
	}
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, unix.SIGUSR1)
	defer signal.Stop(ch)
	if c.record("signal.tgkill", nil, unix.Tgkill(pid, tid, unix.SIGUSR1)) {
		select {
		case got := <-ch:
			c.record("signal.delivered", got == unix.SIGUSR1, nil)
		case <-time.After(3 * time.Second):
			c.record("signal.delivered", false, nil)
		}
	}
	var word uint32 = 1
	// FUTEX_WAIT_PRIVATE with a mismatching value must not sleep.
	_, _, errno := unix.Syscall6(unix.SYS_FUTEX, uintptr(unsafe.Pointer(&word)), 128, 0, 0, 0, 0)
	c["thread.futex_mismatch"] = report.Result{Errno: int(errno)}
}

func (c checks) memory() {
	page := os.Getpagesize()
	mem, err := unix.Mmap(-1, 0, page, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if !c.record("memory.mmap", nil, err) {
		return
	}
	c.record("memory.zero_fill", mem[0] == 0 && mem[page-1] == 0, nil)
	mem[0], mem[page-1] = 1, 2
	c.record("memory.mprotect_unaligned", nil, unix.Mprotect(mem[1:], unix.PROT_READ))
	c.record("memory.mprotect_read", nil, unix.Mprotect(mem, unix.PROT_READ))
	c.record("memory.contents", mem[0] == 1 && mem[page-1] == 2, nil)
	c.record("memory.mprotect_write", nil, unix.Mprotect(mem, unix.PROT_READ|unix.PROT_WRITE))
	if c.record("memory.madvise", nil, unix.Madvise(mem, unix.MADV_DONTNEED)) {
		c.record("memory.discarded", mem[0] == 0 && mem[page-1] == 0, nil)
	}
	c.record("memory.mseal_invalid_flags", nil, unix.Mseal(mem, 1))
	c.record("memory.munmap", nil, unix.Munmap(mem))
	fd, err := unix.MemfdCreate("abi", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if c.record("memory.memfd_create", nil, err) {
		defer unix.Close(fd)
		_, err := unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, unix.F_SEAL_GROW)
		c.record("memory.add_seal", nil, err)
		c.record("memory.truncate_sealed", nil, unix.Ftruncate(fd, 1))
	}
}

func (c checks) epoll() {
	ep, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	if !c.record("epoll.create", nil, err) {
		return
	}
	defer unix.Close(ep)
	var pipe [2]int
	if !c.record("epoll.pipe2", nil, unix.Pipe2(pipe[:], unix.O_NONBLOCK|unix.O_CLOEXEC)) {
		return
	}
	defer unix.Close(pipe[0])
	defer unix.Close(pipe[1])
	ev := unix.EpollEvent{Fd: 73, Events: unix.EPOLLIN | unix.EPOLLONESHOT}
	control := func(op int) error { return unix.EpollCtl(ep, op, pipe[0], &ev) }
	wait := func(key string) {
		var events [2]unix.EpollEvent
		n, err := unix.EpollWait(ep, events[:], 0)
		if c.record("epoll."+key, n, err) && n > 0 {
			c.record("epoll."+key+"_event", fmt.Sprintf("%d/%x", events[0].Fd, events[0].Events), nil)
		}
	}
	if !c.record("epoll.add", nil, control(unix.EPOLL_CTL_ADD)) {
		return
	}
	c.record("epoll.duplicate", nil, control(unix.EPOLL_CTL_ADD))
	wait("empty")
	n, err := unix.Write(pipe[1], []byte{1})
	c.record("epoll.write", n, err)
	wait("ready")
	wait("oneshot")
	c.record("epoll.rearm", nil, control(unix.EPOLL_CTL_MOD))
	wait("rearmed")
	c.record("epoll.delete", nil, unix.EpollCtl(ep, unix.EPOLL_CTL_DEL, pipe[0], nil))
	wait("removed")
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "mount-profile" {
		runtime.LockOSThread()
		c := make(checks)
		c.mountProfile()
		if err := json.NewEncoder(os.Stdout).Encode(c); err != nil {
			panic(err)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--abi-child" {
		return
	}
	source := "linux"
	if len(os.Args) == 2 && (os.Args[1] == "podkit-jit" || os.Args[1] == "podkit-interpreter") {
		source = os.Args[1]
	} else if len(os.Args) != 1 {
		panic("run the native probe without arguments")
	}
	if err := run(source); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(source string) error {
	runtime.GOMAXPROCS(2)
	self, err := os.Open(os.Args[0])
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(h, self)
	if err = errors.Join(err, self.Close()); err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "podkit-abi-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	c := make(checks)
	c.identity()
	c.auxiliaryVector()
	c.restartableSequences()
	c.files(dir)
	c.threads()
	c.modern(dir)
	c.validation()
	c.robustUnlock()
	c.rename(dir)
	c.whiteoutRules(dir)
	c.secretExtra()
	c.fanotifyEvents(dir)
	c.memory()
	c.mappings()
	c.epoll()
	c.descriptorABI()
	c.sockets()
	c.splice()
	c.security(dir)
	c.bpfMaps()
	c.privateMemory()
	c.userfault()
	c.record("errno.close_bad_fd", nil, unix.Close(-1))
	_, _, errno := unix.Syscall(unix.SYS_UNAME, 0, 0, 0)
	c["errno.uname_null"] = report.Result{Errno: int(errno)}
	_, _, errno = unix.Syscall(^uintptr(0), 0, 0, 0)
	c["errno.unknown_syscall"] = report.Result{Errno: int(errno)}
	for _, suite := range suites {
		suite(c, dir)
	}
	out := report.Report{Schema: report.Schema, Source: source, Platform: "linux/" + runtime.GOARCH, ProbeSHA256: fmt.Sprintf("%x", h.Sum(nil)), Checks: c}
	return json.NewEncoder(os.Stdout).Encode(out)
}
