package main

import (
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/unix"
)

func init() {
	registerSuite(func(c checks, dir string) {
		c.evidence("socket", "ok", "socket.ipv4.create")
		c.evidence("socketpair", "ok", "socketpair.stream.create")
		c.evidence("socketpair", "error", "socketpair.invalid_flags")
		c.evidence("socketpair", "edge", "socketpair.invalid_family")
		c.evidence("bind", "ok", "socket.ipv4.bind")
		c.evidence("bind", "error", "socket.ipv4.rebind")
		c.evidence("getsockname", "ok", "socket.ipv4.local_address")
		c.evidence("getpeername", "error", "socket.ipv4.unconnected")
		c.evidence("setsockopt", "ok", "socket.ipv4.set_send_buf")
		c.evidence("setsockopt", "error", "socket.ipv4.set_type")
		c.evidence("getsockopt", "ok", "socket.ipv4.send_buf")
		c.evidence("getsockopt", "error", "socket.ipv4.invalid_option")
		c.evidence("shutdown", "ok", "socketpair.stream.shutdown_write")
		c.evidence("shutdown", "error", "socketpair.stream.invalid_shutdown")
		c.evidence("shutdown", "edge", "socket.ipv4.shutdown_unconnected")
		c.evidence("sendmsg", "ok", "socketpair.stream.first")
		c.evidence("sendmsg", "error", "socketpair.stream.after_shutdown")
		c.evidence("sendmsg", "edge", "socketpair.stream.zero_send")
		c.evidence("recvmsg", "ok", "socketpair.stream.read")
		c.evidence("recvmsg", "error", "socketpair.stream.empty")
		c.evidence("recvmsg", "edge", "socketpair.datagram.peek")
		c.unixListener("@" + filepath.Base(dir))
		c.unixDatagrams()
	})
}

func (c checks) unixListener(name string) {
	socket := func(key string, kind int) int {
		fd, err := unix.Socket(unix.AF_UNIX, kind, 0)
		c.record("sys.socket."+key, nil, err)
		return fd
	}
	if fd := socket("error.invalid_flags", unix.SOCK_STREAM|unix.O_CREAT); fd >= 0 {
		unix.Close(fd)
	}
	if fd := socket("edge.zero_type", 0); fd >= 0 {
		unix.Close(fd)
	}
	const flags = unix.SOCK_STREAM | unix.SOCK_NONBLOCK | unix.SOCK_CLOEXEC
	fd := socket("ok.local", flags)
	if fd < 0 {
		return
	}
	defer unix.Close(fd)
	accept := func(key string) {
		conn, _, errno := unix.Syscall(unix.SYS_ACCEPT, uintptr(fd), 0, 0)
		if c.record("sys.accept."+key, nil, syscallError(errno)) {
			c.fdFlags("accepted."+key, int(conn))
			unix.Close(int(conn))
		}
	}
	accept4 := func(key string, flags int) {
		conn, _, errno := unix.Syscall6(unix.SYS_ACCEPT4, uintptr(fd), 0, 0, uintptr(flags), 0, 0)
		if c.record("sys.accept4."+key, nil, syscallError(errno)) {
			c.fdFlags("accepted4."+key, int(conn))
			unix.Close(int(conn))
		}
	}
	c.record("sys.listen.error.unbound", nil, unix.Listen(fd, 1))
	addr := &unix.SockaddrUnix{Name: name}
	if !c.record("sys.bind.edge.abstract", nil, unix.Bind(fd, addr)) {
		return
	}
	accept("error.not_listening")
	c.record("sys.listen.edge.zero_backlog", nil, unix.Listen(fd, 0))
	c.record("sys.listen.ok.local", nil, unix.Listen(fd, 2))
	accept("edge.empty")
	accept4("error.invalid_flags", unix.O_RDWR)
	accept4("edge.empty", unix.SOCK_NONBLOCK)
	var size uint32
	var b [128]byte
	getName := func(key string, syscall, socket uintptr, length uint32) {
		size = length
		_, _, errno := unix.Syscall(syscall, socket, uintptr(unsafe.Pointer(&b)), uintptr(unsafe.Pointer(&size)))
		c.record("sys."+key, int(size) == len(name)+2, syscallError(errno))
	}
	_, _, errno := unix.Syscall(unix.SYS_GETSOCKNAME, uintptr(fd), 0, 0)
	c.record("sys.getsockname.error.null_arguments", nil, syscallError(errno))
	getName("getsockname.edge.zero_length", unix.SYS_GETSOCKNAME, uintptr(fd), 0)
	getName("getsockname.error.negative_length", unix.SYS_GETSOCKNAME, uintptr(fd), ^uint32(0))
	for _, call := range []string{"accept", "accept4"} {
		client := socket("ok."+call, flags)
		if client < 0 {
			continue
		}
		if call == "accept" {
			c.record("sys.connect.error.no_listener", nil, unix.Connect(client, &unix.SockaddrUnix{Name: name + "-missing"}))
		}
		if c.record("sys.connect.ok."+call, nil, unix.Connect(client, addr)) {
			if call == "accept" {
				c.record("sys.connect.edge.already_connected", nil, unix.Connect(client, addr))
				getName("getpeername.edge.short", unix.SYS_GETPEERNAME, uintptr(client), 1)
				peer, err := unix.Getpeername(client)
				u, ok := peer.(*unix.SockaddrUnix)
				c.record("sys.getpeername.ok.abstract", ok && u.Name == name, err)
				accept("ok.local")
			} else {
				accept4("ok.local", unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC)
			}
		}
		unix.Close(client)
	}
}

func (c checks) unixDatagrams() {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK, 0)
	if !c.record("sys.socketpair.ok.datagrams", nil, err) {
		return
	}
	a, b := pair[0], pair[1]
	defer unix.Close(a)
	defer unix.Close(b)
	var length uint32
	var value uint32
	_, _, errno := unix.Syscall6(unix.SYS_GETSOCKOPT, uintptr(a), unix.SOL_SOCKET, unix.SO_TYPE, uintptr(unsafe.Pointer(&value)), uintptr(unsafe.Pointer(&length)), 0)
	c.record("sys.getsockopt.edge.zero_length", []uint32{value, length}, syscallError(errno))
	length = 1
	_, _, errno = unix.Syscall6(unix.SYS_GETSOCKOPT, uintptr(a), unix.SOL_SOCKET, unix.SO_TYPE, uintptr(unsafe.Pointer(&value)), uintptr(unsafe.Pointer(&length)), 0)
	c.record("sys.getsockopt.edge.truncate", []uint32{value, length}, syscallError(errno))
	length = ^uint32(0)
	_, _, errno = unix.Syscall6(unix.SYS_GETSOCKOPT, uintptr(a), unix.SOL_SOCKET, unix.SO_TYPE, uintptr(unsafe.Pointer(&value)), uintptr(unsafe.Pointer(&length)), 0)
	c.record("sys.getsockopt.error.negative_length", nil, syscallError(errno))
	_, _, errno = unix.Syscall6(unix.SYS_SETSOCKOPT, uintptr(a), unix.SOL_SOCKET, unix.SO_SNDBUF, uintptr(unsafe.Pointer(&value)), 3, 0)
	c.record("sys.setsockopt.edge.short", nil, syscallError(errno))

	var buf [2]byte
	receive := func(key string, flags int) {
		n, _, err := unix.Recvfrom(b, buf[:], flags)
		c.record("sys.recvfrom."+key, []any{n, buf}, err)
	}
	c.record("sys.sendto.error.bad_descriptor", nil, unix.Sendto(-1, nil, 0, nil))
	c.record("sys.sendto.ok.packet", nil, unix.Sendto(a, []byte("abc"), 0, nil))
	receive("edge.peek_truncated", unix.MSG_TRUNC|unix.MSG_PEEK)
	receive("ok.payload", 0)
	c.record("sys.sendto.edge.empty", nil, unix.Sendto(a, nil, 0, nil))
	receive("edge.empty", 0)
	receive("error.drained", 0)

	type mmsghdr struct {
		hdr unix.Msghdr
		n   uint32
	}
	var msgs [2]mmsghdr
	var iovs [2]unix.Iovec
	buf = [2]byte{'x', 'y'}
	for i := range msgs {
		iovs[i] = unix.Iovec{Base: &buf[i], Len: 1}
		msgs[i].hdr = unix.Msghdr{Iov: &iovs[i], Iovlen: 1}
	}
	batch := func(key string, syscall uintptr, fd int, ptr *mmsghdr, count uintptr) {
		n, _, errno := unix.Syscall6(syscall, uintptr(fd), uintptr(unsafe.Pointer(ptr)), count, unix.MSG_DONTWAIT, 0, 0)
		c.record("sys."+key, []any{n, msgs[0].n, msgs[1].n, buf}, syscallError(errno))
	}
	batch("sendmmsg.edge.zero_count", unix.SYS_SENDMMSG, a, nil, 0)
	batch("sendmmsg.error.null_array", unix.SYS_SENDMMSG, a, nil, 1)
	batch("sendmmsg.ok.two_packets", unix.SYS_SENDMMSG, a, &msgs[0], 2)
	msgs[0].n, msgs[1].n = 0, 0
	buf = [2]byte{}
	batch("recvmmsg.edge.zero_count", unix.SYS_RECVMMSG, b, nil, 0)
	batch("recvmmsg.ok.two_packets", unix.SYS_RECVMMSG, b, &msgs[0], 2)
	batch("recvmmsg.error.drained", unix.SYS_RECVMMSG, b, &msgs[0], 1)
}
