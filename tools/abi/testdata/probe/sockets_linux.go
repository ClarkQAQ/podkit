package main

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// Send data only through anonymous AF_UNIX pairs. IP probes reserve a local
// ephemeral port without listening, connecting or transmitting packets.
func (c checks) sockets() {
	for _, bad := range []struct {
		key                    string
		family, kind, protocol int
	}{
		{"flags", unix.AF_UNIX, unix.SOCK_STREAM | unix.O_CREAT, 0},
		{"protocol", unix.AF_UNIX, unix.SOCK_STREAM, unix.IPPROTO_TCP},
		{"family", unix.AF_INET, unix.SOCK_STREAM, 0},
	} {
		pair, err := unix.Socketpair(bad.family, bad.kind, bad.protocol)
		if c.record("socketpair.invalid_"+bad.key, nil, err) {
			unix.Close(pair[0])
			unix.Close(pair[1])
		}
	}
	c.unixPair("socketpair.stream.", unix.SOCK_STREAM)
	c.unixPair("socketpair.datagram.", unix.SOCK_DGRAM)
	c.unixPair("socketpair.seqpacket.", unix.SOCK_SEQPACKET)
	c.localBind("socket.ipv4.", unix.AF_INET, unix.SOCK_STREAM, &unix.SockaddrInet4{})
	c.localBind("socket.ipv6.", unix.AF_INET6, unix.SOCK_DGRAM, &unix.SockaddrInet6{})
}

func (c checks) socketOptions(key string, fd int) {
	for _, opt := range []struct {
		name string
		id   int
	}{
		{"type", unix.SO_TYPE}, {"protocol", unix.SO_PROTOCOL}, {"domain", unix.SO_DOMAIN},
		{"error", unix.SO_ERROR}, {"listening", unix.SO_ACCEPTCONN}, {"invalid_option", 0x7fffffff},
		{"send_low_water", unix.SO_SNDLOWAT}, {"recv_low_water", unix.SO_RCVLOWAT},
	} {
		v, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, opt.id)
		c.record(key+opt.name, v, err)
	}
	c.record(key+"set_type", nil, unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE, unix.SOCK_STREAM))
	c.record(key+"set_send_buf", nil, unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF, 8192))
	v, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF)
	c.record(key+"send_buf", v, err)
}

func (c checks) unixPair(key string, kind int) {
	pair, err := unix.Socketpair(unix.AF_UNIX, kind|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if !c.record(key+"create", nil, err) {
		return
	}
	a, b := pair[0], pair[1]
	defer unix.Close(b)
	c.fdFlags(key+"fd", a)
	c.socketOptions(key, a)
	cred, err := unix.GetsockoptUcred(b, unix.SOL_SOCKET, unix.SO_PEERCRED)
	c.record(key+"credentials", cred != nil && int(cred.Pid) == unix.Getpid() && int(cred.Uid) == unix.Geteuid() && int(cred.Gid) == unix.Getegid(), err)
	send := func(name, data string, fd int) {
		n, err := unix.SendmsgN(fd, []byte(data), nil, nil, unix.MSG_NOSIGNAL)
		c.record(key+name, n, err)
	}
	recv := func(name string, size, flags int) {
		buf := make([]byte, size)
		n, _, out, _, err := unix.Recvmsg(b, buf, nil, flags)
		if err != nil {
			c.record(key+name, nil, err)
			return
		}
		c.record(key+name, fmt.Sprintf("%d/%x/%x", n, out, buf[:min(n, size)]), nil)
	}
	recv("empty", 4, 0)
	send("zero_send", "", a)
	recv("zero_recv", 4, 0)
	send("first", "ab", a)
	send("second", "cde", a)
	recv("peek", 1, unix.MSG_PEEK|unix.MSG_TRUNC)
	recv("read", 3, 0)
	recv("remaining", 8, 0)
	c.record(key+"invalid_shutdown", nil, unix.Shutdown(a, 3))
	c.record(key+"shutdown_write", nil, unix.Shutdown(a, unix.SHUT_WR))
	send("after_shutdown", "x", a)
	recv("eof", 4, 0)
	c.record(key+"close", nil, unix.Close(a))
	recv("after_close", 4, 0)
	send("peer_closed", "x", b)
}

func (c checks) localBind(key string, domain, kind int, addr unix.Sockaddr) {
	fd, err := unix.Socket(domain, kind|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if !c.record(key+"create", nil, err) {
		return
	}
	defer unix.Close(fd)
	c.socketOptions(key, fd)
	_, err = unix.Getpeername(fd)
	c.record(key+"unconnected", nil, err)
	if !c.record(key+"bind", nil, unix.Bind(fd, addr)) {
		return
	}
	local, err := unix.Getsockname(fd)
	valid := false
	switch a := local.(type) {
	case *unix.SockaddrInet4:
		valid = domain == unix.AF_INET && a.Port != 0 && a.Addr == [4]byte{}
	case *unix.SockaddrInet6:
		valid = domain == unix.AF_INET6 && a.Port != 0 && a.Addr == [16]byte{} && a.ZoneId == 0
	}
	c.record(key+"local_address", valid, err)
	c.record(key+"rebind", nil, unix.Bind(fd, addr))
	c.record(key+"shutdown_unconnected", nil, unix.Shutdown(fd, unix.SHUT_RDWR))
}
