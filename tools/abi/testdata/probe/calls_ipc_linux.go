package main

import (
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

func init() {
	registerSuite(func(c checks, dir string) {
		c.posixQueue(filepath.Base(dir))
		c.sysvQueue()
		c.sysvSemaphores()
		c.sysvSharedMemory()
	})
}

func (c checks) posixQueue(name string) {
	path, _ := unix.BytePtrFromString(name)
	attr := [8]int64{0, 2, 4}
	const flags = unix.O_CREAT | unix.O_EXCL | unix.O_RDWR | unix.O_NONBLOCK
	open := func(key string, p *byte) uintptr {
		fd, _, errno := unix.Syscall6(unix.SYS_MQ_OPEN, uintptr(unsafe.Pointer(p)), flags, 0600, uintptr(unsafe.Pointer(&attr)), 0, 0)
		c.record("sys.mq_open."+key, nil, syscallError(errno))
		return fd
	}
	unlink := func(key string, p *byte) {
		_, _, errno := unix.Syscall(unix.SYS_MQ_UNLINK, uintptr(unsafe.Pointer(p)), 0, 0)
		c.record("sys.mq_unlink."+key, nil, syscallError(errno))
	}
	fd := open("ok.create", path)
	if fd == ^uintptr(0) {
		return
	}
	defer unix.Close(int(fd))
	open("error.exclusive", path)
	var empty byte
	open("edge.empty_name", &empty)
	unlink("edge.empty_name", &empty)
	unlink("ok.open_descriptor", path)
	unlink("error.removed", path)

	type sigevent struct {
		cookie *[32]byte
		signo  int32
		mode   int32
		pad    [48]byte
	}
	event := sigevent{mode: 1} // SIGEV_NONE
	notify := func(key string, ev *sigevent) {
		_, _, errno := unix.Syscall(unix.SYS_MQ_NOTIFY, fd, uintptr(unsafe.Pointer(ev)), 0)
		c.record("sys.mq_notify."+key, nil, syscallError(errno))
	}
	notify("ok.register", &event)
	notify("error.duplicate", &event)
	notify("edge.unregister", nil)
	event.mode = 0xff
	notify("error.bad_mode", &event)
	event.mode = 2 // SIGEV_THREAD
	notify("error.null_cookie", &event)
	event.cookie = &[32]byte{0: 7, 30: 29}
	event.signo = -1
	notify("error.bad_descriptor", &event)
	event.signo = int32(fd)
	notify("error.non_socket", &event)
	nl, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if c.record("mq.netlink", nil, err) {
		defer unix.Close(nl)
		event.signo = int32(nl)
		notify("ok.thread", &event)
		notify("edge.remove_thread", nil)
		notify("ok.rearm_thread", &event)
	}
	readCookie := func(key string) {
		if nl < 0 {
			return
		}
		var cookie [32]byte
		n, err := unix.Read(nl, cookie[:])
		c.record("mq.cookie."+key, []any{n, cookie}, err)
	}
	readCookie("removed")

	buf := [4]byte{'d', 'a', 't', 'a'}
	send := func(key string, n, priority uintptr) {
		_, _, errno := unix.Syscall6(unix.SYS_MQ_TIMEDSEND, fd, uintptr(unsafe.Pointer(&buf)), n, priority, 0, 0)
		c.record("sys.mq_timedsend."+key, nil, syscallError(errno))
	}
	send("error.priority", 4, 32768)
	send("ok.send", 4, 1)
	readCookie("woken")
	send("edge.empty_max_priority", 0, 32767)
	send("error.full", 1, 0)
	c.invoke("mq_timedsend.error.full_and_null", unix.SYS_MQ_TIMEDSEND, fd, 0, 4, 0)
	c.invoke("mq_timedsend.edge.priority_before_fd", unix.SYS_MQ_TIMEDSEND, ^uintptr(0), 0, 0, 32768)
	c.invoke("mq_timedsend.edge.time_before_priority", unix.SYS_MQ_TIMEDSEND, fd, 0, 0, 32768, 1)
	c.invoke("mq_timedreceive.edge.time_before_fd", unix.SYS_MQ_TIMEDRECEIVE, ^uintptr(0), 0, 0, 0, 1)
	c.invoke("mq_getsetattr.edge.attr_before_fd", unix.SYS_MQ_GETSETATTR, ^uintptr(0), 1, 0)

	var old [8]int64
	_, _, errno := unix.Syscall(unix.SYS_MQ_GETSETATTR, fd, 0, uintptr(unsafe.Pointer(&old)))
	c.record("sys.mq_getsetattr.ok.read", old, syscallError(errno))
	attr[0] = unix.O_RDWR
	_, _, errno = unix.Syscall(unix.SYS_MQ_GETSETATTR, fd, uintptr(unsafe.Pointer(&attr)), 0)
	c.record("sys.mq_getsetattr.error.bad_flags", nil, syscallError(errno))
	_, _, errno = unix.Syscall(unix.SYS_MQ_GETSETATTR, fd, 0, 0)
	c.record("sys.mq_getsetattr.edge.null_pointers", nil, syscallError(errno))

	receive := func(key string, size uintptr) {
		var data [4]byte
		var priority uint32
		n, _, errno := unix.Syscall6(unix.SYS_MQ_TIMEDRECEIVE, fd, uintptr(unsafe.Pointer(&data)), size, uintptr(unsafe.Pointer(&priority)), 0, 0)
		c.record("sys.mq_timedreceive."+key, []any{n, priority, data}, syscallError(errno))
	}
	receive("error.short", 3)
	receive("edge.empty_max_priority", 4)
	receive("ok.read", 4)
	receive("error.drained", 4)
	send("ok.before_fault", 4, 9)
	var priority uint32
	_, _, errno = unix.Syscall6(unix.SYS_MQ_TIMEDRECEIVE, fd, 0, 4, uintptr(unsafe.Pointer(&priority)), 0, 0)
	c.record("sys.mq_timedreceive.error.null_buffer", nil, syscallError(errno))
	c.record("mq.priority_after_fault", priority, nil)
	receive("edge.after_fault", 4)
	send("ok.before_priority_fault", 4, 3)
	var unchanged [4]byte
	c.invoke("mq_timedreceive.error.bad_priority", unix.SYS_MQ_TIMEDRECEIVE, fd, uintptr(unsafe.Pointer(&unchanged)), 4, 1)
	c.record("mq.buffer_after_fault", unchanged, nil)
	receive("edge.after_priority_fault", 4)
}

func (c checks) sysvQueue() {
	key := uintptr(unix.Getpid()) | 1<<28
	const flags = unix.IPC_CREAT | unix.IPC_EXCL | 0600
	id, _, errno := unix.Syscall(unix.SYS_MSGGET, key, flags, 0)
	if !c.record("sys.msgget.ok.create", nil, syscallError(errno)) {
		return
	}
	defer unix.Syscall(unix.SYS_MSGCTL, id, unix.IPC_RMID, 0)
	_, _, errno = unix.Syscall(unix.SYS_MSGGET, key, flags, 0)
	c.record("sys.msgget.error.exclusive", nil, syscallError(errno))
	found, _, errno := unix.Syscall(unix.SYS_MSGGET, key, 0, 0)
	c.record("sys.msgget.edge.lookup", found == id, syscallError(errno))

	msg := [2]uint64{0, 42}
	send := func(key string, typ, size uintptr) {
		msg[0] = uint64(typ)
		_, _, errno := unix.Syscall6(unix.SYS_MSGSND, id, uintptr(unsafe.Pointer(&msg)), size, 04000, 0, 0)
		c.record("sys.msgsnd."+key, nil, syscallError(errno))
	}
	send("error.zero_type", 0, 1)
	send("ok.scalar", 2, 8)
	send("edge.empty", 1, 0)

	var state [15]uint64
	_, _, errno = unix.Syscall(unix.SYS_MSGCTL, id, unix.IPC_STAT, uintptr(unsafe.Pointer(&state)))
	c.record("sys.msgctl.ok.contents", state[9:11], syscallError(errno))
	_, _, errno = unix.Syscall(unix.SYS_MSGCTL, id, unix.IPC_STAT, 0)
	c.record("sys.msgctl.error.null_stat", nil, syscallError(errno))
	_, _, errno = unix.Syscall(unix.SYS_MSGCTL, id, unix.IPC_STAT|256, uintptr(unsafe.Pointer(&state)))
	c.record("sys.msgctl.edge.ipc64", state[9:11], syscallError(errno))

	receive := func(key string, size, typ, flags uintptr) {
		var out [2]uint64
		n, _, errno := unix.Syscall6(unix.SYS_MSGRCV, id, uintptr(unsafe.Pointer(&out)), size, typ, flags|04000, 0)
		c.record("sys.msgrcv."+key, []any{n, out}, syscallError(errno))
	}
	receive("error.short", 1, 2, 0)
	receive("edge.lowest_type", 0, ^uintptr(1), 0)
	receive("ok.payload", 8, 0, 0)
	receive("error.empty", 8, 0, 0)
	send("ok.before_fault", 3, 8)
	c.invoke("msgrcv.error.null_buffer", unix.SYS_MSGRCV, id, 0, 8, 0, 04000)
	receive("edge.after_fault", 8, 0, 0)
}

func (c checks) sysvSemaphores() {
	_, _, errno := unix.Syscall(unix.SYS_SEMGET, unix.IPC_PRIVATE, 0, 0600)
	c.record("sys.semget.error.zero_count", nil, syscallError(errno))
	_, _, errno = unix.Syscall(unix.SYS_SEMGET, unix.IPC_PRIVATE, 32001, 0600)
	c.record("sys.semget.edge.over_max", nil, syscallError(errno))
	id, _, errno := unix.Syscall(unix.SYS_SEMGET, unix.IPC_PRIVATE, 2, 0600)
	if !c.record("sys.semget.ok.private", nil, syscallError(errno)) {
		return
	}
	defer unix.Syscall6(unix.SYS_SEMCTL, id, 0, unix.IPC_RMID, 0, 0, 0)
	const getval, setval = 12, 16
	var stat [13]uint64
	_, _, errno = unix.Syscall6(unix.SYS_SEMCTL, id, 0, unix.IPC_STAT|256, uintptr(unsafe.Pointer(&stat)), 0, 0)
	c.record("sys.semctl.edge.ipc64", nil, syscallError(errno))
	_, _, errno = unix.Syscall6(unix.SYS_SEMCTL, id, 0, unix.IPC_STAT, uintptr(unsafe.Pointer(&stat)), 0, 0)
	count := 8
	if runtime.GOARCH == "amd64" {
		count = 10
	}
	c.record("sys.semctl.ok.stat", []uint64{stat[6], stat[count], stat[count+1], stat[count+2]}, syscallError(errno))
	_, _, errno = unix.Syscall6(unix.SYS_SEMCTL, id, 2, getval, 0, 0, 0)
	c.record("sys.semctl.error.index", nil, syscallError(errno))
	_, _, errno = unix.Syscall6(unix.SYS_SEMCTL, id, 1, setval, 32767, 0, 0)
	c.record("sys.semctl.edge.max", nil, syscallError(errno))

	ops := [2][3]int16{{0, 1, 04000}, {1, -1, 04000}}
	semop := func(key string, count uintptr) {
		_, _, errno := unix.Syscall(unix.SYS_SEMOP, id, uintptr(unsafe.Pointer(&ops)), count)
		c.record("sys.semop."+key, nil, syscallError(errno))
	}
	semop("edge.zero_count", 0)
	semop("ok.transfer", 2)
	ops[1][1] = 2
	semop("error.overflow", 2)
	value, _, errno := unix.Syscall6(unix.SYS_SEMCTL, id, 0, getval, 0, 0, 0)
	c.record("sys.semctl.ok.after_rollback", value, syscallError(errno))

	ops[0] = [3]int16{0, -1, 0}
	timed := func(key string, ns int64) {
		ts := unix.Timespec{Nsec: ns}
		_, _, errno := unix.Syscall6(unix.SYS_SEMTIMEDOP, id, uintptr(unsafe.Pointer(&ops)), 1, uintptr(unsafe.Pointer(&ts)), 0, 0)
		c.record("sys.semtimedop."+key, nil, syscallError(errno))
	}
	timed("error.nanoseconds", 1e9)
	timed("ok.decrement", 0)
	timed("edge.expired", 0)
}

func (c checks) sysvSharedMemory() {
	_, err := unix.SysvShmGet(unix.IPC_PRIVATE, 0, 0600)
	c.record("sys.shmget.error.zero_size", nil, err)
	id, err := unix.SysvShmGet(unix.IPC_PRIVATE, 1, 0600)
	if c.record("sys.shmget.edge.one_byte", nil, err) {
		unix.SysvShmCtl(id, unix.IPC_RMID, nil)
	}
	id, err = unix.SysvShmGet(unix.IPC_PRIVATE, 4097, 0600)
	if !c.record("sys.shmget.ok.private", nil, err) {
		return
	}
	defer unix.SysvShmCtl(id, unix.IPC_RMID, nil)
	_, err = unix.SysvShmCtl(id, unix.IPC_STAT, nil)
	c.record("sys.shmctl.error.null_stat", nil, err)
	_, _, errno := unix.Syscall(unix.SYS_SHMAT, uintptr(id), 1, 0)
	c.record("sys.shmat.error.unaligned", nil, syscallError(errno))
	data, err := unix.SysvShmAttach(id, 0, 0)
	if !c.record("sys.shmat.ok.attach", len(data), err) || len(data) == 0 {
		return
	}
	data[len(data)-1] = 7
	view, err := unix.SysvShmAttach(id, 0, unix.SHM_RDONLY)
	if err == nil && len(view) > 0 {
		c.record("sys.shmat.edge.readonly_alias", view[len(view)-1], nil)
	} else {
		c.record("sys.shmat.edge.readonly_alias", len(view), err)
	}
	var info unix.SysvShmDesc
	_, err = unix.SysvShmCtl(id, unix.IPC_STAT|256, &info)
	c.record("sys.shmctl.edge.ipc64", nil, err)
	_, err = unix.SysvShmCtl(id, unix.IPC_STAT, &info)
	c.record("sys.shmctl.ok.stat", []uint64{info.Segsz, info.Nattch}, err)
	_, err = unix.SysvShmCtl(id, unix.IPC_RMID, nil)
	c.record("sys.shmctl.edge.remove_attached", nil, err)
	_, _, errno = unix.Syscall(unix.SYS_SHMDT, uintptr(unsafe.Pointer(&data[1])), 0, 0)
	c.record("sys.shmdt.error.unaligned", nil, syscallError(errno))
	c.record("sys.shmdt.ok.detach", nil, unix.SysvShmDetach(data))
	_, _, errno = unix.Syscall(unix.SYS_SHMDT, uintptr(unsafe.Pointer(&data[0])), 0, 0)
	c.record("sys.shmdt.edge.twice", nil, syscallError(errno))
	if len(view) > 0 {
		c.record("sys.shmdt.ok.last", nil, unix.SysvShmDetach(view))
	}
}
