package linux

import (
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit/internal/memory"
	"github.com/ClarkQAQ/podkit/internal/vfs"
	"github.com/ClarkQAQ/podkit/network"
)

func socketTask(t *testing.T, cfg *network.Config) *task {
	t.Helper()
	k, err := New(t.Context(), vfs.New(), Options{Network: cfg})
	if err != nil {
		t.Fatal(err)
	}
	p := &task{Kernel: k, Space: memory.New(8), fds: map[int]*file{}, clo: map[int]bool{}, ctx: t.Context()}
	p.ID = 1
	p.Dir = "/"
	if !p.Map(0x1000, 0x4000, 3, false) {
		t.Fatal("map")
	}
	t.Cleanup(func() {
		k.mu.Lock()
		for fd := range p.fds {
			p.closefd(fd)
		}
		k.mu.Unlock()
		k.Close()
	})
	return p
}

func socketOp(t *testing.T, p *task, num uint64, args ...uint64) uint64 {
	t.Helper()
	var regs [6]uint64
	copy(regs[:], args)
	end := time.Now().Add(3 * time.Second)
	for {
		p.waiting = false
		r := p.socketcall(num, regs)
		if r < 0 {
			t.Fatalf("socket syscall %d %x: errno %d", num, args, -r)
		}
		if !p.waiting {
			return uint64(r)
		}
		if time.Now().After(end) {
			t.Fatalf("timeout in syscall %d %x", num, args)
		}
		time.Sleep(time.Millisecond)
	}
}

func asyncSocketTask(t *testing.T) *task {
	p := socketTask(t, nil)
	p.Group, p.tasks[p.ID] = p.ID, p
	t.Cleanup(func() {
		p.mu.Lock()
		delete(p.tasks, p.ID)
		p.mu.Unlock()
	})
	return p
}

func TestSocketAsyncOwner(t *testing.T) {
	p := asyncSocketTask(t)
	socketOp(t, p, 199, afUnix, sockStream, 0, 0x1100)
	checkCall(t, p, 2, 23, 0)
	checkCall(t, p, -14, 29, 0, 0x5452, 0x9000)
	p.Put32(0x1200, 1)
	checkCall(t, p, 0, 29, 0, 0x5421, 0x1200)
	checkCall(t, p, 0, 29, 2, 0x5452, 0x1200)
	checkCall(t, p, 2|nonblock|0x2000, 25, 0, 3)
	checkCall(t, p, -3, 25, 0, 8, 12345)
	checkCall(t, p, 0, 25, 0, 8, uint64(p.ID))
	checkCall(t, p, int64(p.ID), 25, 2, 9)
	checkCall(t, p, 1, 64, 1, 0x1200, 1)
	if p.Pending != 1<<(29-1) {
		t.Fatalf("SIGIO pending mask = %x", p.Pending)
	}
	p.dequeueSignal(29)
	checkCall(t, p, 0, 25, 2, 4, nonblock)
	checkCall(t, p, 2|nonblock, 25, 0, 3)
	checkCall(t, p, 1, 64, 1, 0x1200, 1)
	if p.Pending != 0 {
		t.Fatal("received SIGIO after disabling O_ASYNC")
	}
	checkCall(t, p, -22, 25, 0, 8, 1<<31)
	checkCall(t, p, -3, 25, 0, 8, uint64(1<<32-12345))
	checkCall(t, p, 0, 25, 0, 8, uint64(-p.pgid()))
	checkCall(t, p, -int64(p.pgid()), 25, 2, 9)
	checkCall(t, p, 0, 25, 0, 4, asyncIO)
	checkCall(t, p, 2|asyncIO, 25, 2, 3)
	checkCall(t, p, 1, 64, 1, 0x1200, 1)
	if p.Pending != 1<<(29-1) {
		t.Fatal("missing process group SIGIO")
	}
	p.Put32(0x1200, 0)
	checkCall(t, p, 0, 29, 2, 0x5452, 0x1200)
	checkCall(t, p, 2, 25, 0, 3)
}

func TestSocketAsyncUDP(t *testing.T) {
	p := asyncSocketTask(t)
	fd := socketOp(t, p, 198, afInet, sockDgram, 0)
	addr := []byte{afInet, 0, 0x12, 0x34, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0}
	p.Write(0x1100, addr)
	socketOp(t, p, 200, fd, 0x1100, 16)
	checkCall(t, p, 0, 25, fd, 8, uint64(p.ID))
	checkCall(t, p, 0, 25, fd, 4, asyncIO)
	peer := socketOp(t, p, 198, afInet, sockDgram, 0)
	socketOp(t, p, 206, peer, 0x1200, 1, 0, 0x1100, 16)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		p.mu.Lock()
		pending := p.Pending
		p.mu.Unlock()
		if pending == 1<<(29-1) {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("missing loopback datagram SIGIO")
}

func TestUnixSCMRights(t *testing.T) {
	p := socketTask(t, nil)
	socketOp(t, p, 199, afUnix, sockStream, 0, 0x1100)
	pair := p.Uint64(0x1100)
	a, b := pair&0xffffffff, pair>>32
	if err := p.FS.WriteFile("/tmp/data", []byte("shared"), 0600); err != nil {
		t.Fatal(err)
	}
	fd := p.open("/tmp/data", 0, 0)
	if fd < 0 {
		t.Fatal(fd)
	}
	p.words(0x1200, 0, 0, 0x1300, 1, 0x1400, 24, 0)
	p.words(0x1300, 0x1500, 5)
	p.words(0x1400, 20, 1<<32|1, uint64(fd))
	p.Write(0x1500, []byte("hello"))
	if socketOp(t, p, 211, a, 0x1200, 0) != 5 {
		t.Fatal("sendmsg")
	}
	p.closefd(int(fd))
	p.FS.Remove("/tmp/data", false)
	p.Write(0x1500, []byte("-----"))
	p.Put64(0x1410, 0)
	if socketOp(t, p, 212, b, 0x1200, 0x40000000) != 5 {
		t.Fatal("recvmsg")
	}
	var payload [5]byte
	p.Read(0x1500, payload[:])
	if string(payload[:]) != "hello" {
		t.Fatalf("message %q", payload)
	}
	received := int(p.Uint64(0x1410))
	f := p.fds[received]
	if f == nil || f.node == nil || !p.clo[received] {
		t.Fatal("SCM_RIGHTS not delivered")
	}
	var data [6]byte
	if _, err := f.node.ReadAt(data[:], 0); err != nil || string(data[:]) != "shared" {
		t.Fatalf("file %q %v", data, err)
	}
	p.closefd(int(a))
	if p.ready(int(b), 1)&16 == 0 || socketOp(t, p, 207, b, 0x1000, 8) != 0 {
		t.Fatal("peer EOF")
	}
}

func TestUnixPassCredentialsWithRights(t *testing.T) {
	p := socketTask(t, nil)
	checkCall(t, p, 0, 199, afUnix, sockSeqPacket, 0, 0x1000)
	p.Put32(0x1100, 1)
	checkCall(t, p, 0, 208, 1, 1, 16, 0x1100, 4)

	// A different process inherited the socket and sends a descriptor.
	p.ID, p.Group = 23, 19
	p.UID, p.GID = 123, 456
	p.UserIDs = &savedIDs{Real: 101, Saved: 123}
	p.GroupIDs = &savedIDs{Real: 202, Saved: 456}
	p.words(0x1200, 0, 0, 0x1300, 1, 0x1400, 24, 0)
	p.words(0x1300, 0x1500, 4)
	p.words(0x1400, 20, 1<<32|1, 0)
	p.Write(0x1500, []byte("ping"))
	checkCall(t, p, 4, 211, 0, 0x1200)

	p.ID, p.Group = 1, 1
	p.UserIDs, p.GroupIDs = nil, nil
	p.words(0x1200, 0, 0, 0x1300, 1, 0x1600, 24, 0)
	checkCall(t, p, 4, 212, 1, 0x1200, msgPeek)
	if p.Uint64(0x1228) != 24 || p.Uint64(0x1230) != 8 || p.Uint64(0x1600) != 24 || p.Uint64(0x1610) != 101<<32|19 {
		t.Fatal("truncated credential or MSG_CTRUNC missing")
	}
	p.Put64(0x1228, 56)
	checkCall(t, p, 4, 212, 1, 0x1200, 0x40000000)
	if p.Uint64(0x1228) != 56 || p.Uint64(0x1230) != 0x40000000 ||
		p.Uint64(0x1600) != 28 || p.Uint64(0x1608) != 2<<32|1 ||
		p.Uint64(0x1610) != 101<<32|19 || uint32(p.Uint64(0x1618)) != 202 {
		t.Fatal("expected SCM_CREDENTIALS with sender TGID and real IDs")
	}
	if p.Uint64(0x1620) != 20 || p.Uint64(0x1628) != 1<<32|1 || uint32(p.Uint64(0x1630)) != 2 ||
		p.fds[2] != p.fds[0] || !p.clo[2] || p.fds[0].refs != 2 {
		t.Fatal("SCM_RIGHTS missing after credentials")
	}
}

func TestUnixStreamCredentials(t *testing.T) {
	p := socketTask(t, nil)
	checkCall(t, p, 0, 199, afUnix, sockStream, 0, 0x1000)
	p.Put32(0x1100, 1)
	checkCall(t, p, 0, 208, 1, 1, 16, 0x1100, 4)
	checkCall(t, p, 2, 64, 0, 0x1500, 2)
	p.ID = 2
	checkCall(t, p, 3, 64, 0, 0x1500, 3)
	p.words(0x1200, 0, 0, 0x1300, 1, 0x1400, 32, 0)
	p.words(0x1300, 0x1500, 8)
	for _, test := range []struct{ n, pid uint64 }{{2, 1}, {3, 2}} {
		checkCall(t, p, int64(test.n), 212, 1, 0x1200)
		if p.Uint64(0x1228) != 32 || p.Uint64(0x1410) != test.pid {
			t.Fatalf("wrong credentials for PID %d", test.pid)
		}
	}
}

func TestUnixExplicitCredentials(t *testing.T) {
	p := socketTask(t, nil)
	checkCall(t, p, 0, 199, afUnix, sockDgram, 0, 0x1000)
	p.Put32(0x1100, 1)
	checkCall(t, p, 0, 208, 1, 1, 16, 0x1100, 4)
	p.words(0x1200, 0, 0, 0, 0, 0x1400, 32, 0)
	p.words(0x1400, 24, 2<<32|1, 1, 0)
	checkCall(t, p, -22, 211, 0, 0x1200)
	p.Put64(0x1400, 28)
	p.Put32(0x1410, 55)
	checkCall(t, p, -1, 211, 0, 0x1200)
	p.Put32(0x1410, 1)
	p.Put32(0x1414, 42)
	checkCall(t, p, -1, 211, 0, 0x1200)
	p.UserIDs = &savedIDs{Saved: 42}
	checkCall(t, p, 0, 211, 0, 0x1200)
	p.Put64(0x1410, 0)
	checkCall(t, p, 0, 212, 1, 0x1200)
	if p.Uint64(0x1410) != 42<<32|1 {
		t.Fatal("missing explicit credentials on empty datagram")
	}
}

func TestUnixStreamRightsBoundary(t *testing.T) {
	p := socketTask(t, nil)
	checkCall(t, p, 0, 199, afUnix, sockStream|nonblock, 0, 0x1000)
	checkCall(t, p, 0, 206, 0, 0x1000, 0)
	checkCall(t, p, -11, 207, 1, 0x1100, 8)
	r := p.fds[0]
	for _, msg := range []message{
		{data: []byte("ab")}, {data: []byte("cd")},
		{data: []byte("efgh"), rights: []*file{r}}, {data: []byte("ij")},
	} {
		if n := p.sendSocket(r, msg, nil, 0); n != int64(len(msg.data)) {
			t.Fatalf("send %s = %d", msg.data, n)
		}
	}
	read := func(size int, flags uint64, want string, rights int) {
		t.Helper()
		msg, n := p.recvSocket(p.fds[1], make([]byte, size), flags)
		defer releaseRights(msg.rights)
		if n != int64(len(want)) || string(msg.data) != want || len(msg.rights) != rights {
			t.Fatalf("recv %d bytes = %d, %q, %d rights", size, n, msg.data, len(msg.rights))
		}
	}
	read(10, msgPeek, "abcdefgh", 1)
	read(6, 0, "abcdef", 1)
	read(10, 0, "ghij", 0)
	if r.refs != 1 {
		t.Fatalf("descriptor references = %d", r.refs)
	}
}

func TestUnixDatagramShutdown(t *testing.T) {
	p := socketTask(t, nil)
	checkCall(t, p, 0, 199, afUnix, sockDgram|nonblock, 0, 0x1000)
	checkCall(t, p, 0, 206, 0, 0x1000, 0)
	checkCall(t, p, 0, 207, 1, 0x1100, 8)
	checkCall(t, p, 0, 210, 0, 1)
	checkCall(t, p, -11, 207, 1, 0x1100, 8)
	checkCall(t, p, 0, 57, 0)
	if got := p.ready(1, 0x2005); got != 4 {
		t.Fatalf("peer close poll events = %#x", got)
	}
	checkCall(t, p, -11, 207, 1, 0x1100, 8)
	checkCall(t, p, -111, 206, 1, 0x1100, 1)
	checkCall(t, p, -107, 206, 1, 0x1100, 1)
}

func TestUnixSocketOptions(t *testing.T) {
	p := socketTask(t, nil)
	p.ID, p.Group = 22, 17
	checkCall(t, p, -22, 199, afUnix, sockStream|64, 0, 0x1000)
	checkCall(t, p, -93, 199, afUnix, sockStream, 6, 0x1000)
	checkCall(t, p, 0, 199, afUnix, sockStream, 0, 0x1000)
	p.Put32(0x1100, 12)
	checkCall(t, p, 0, 209, 0, 1, 17, 0x1200, 0x1100)
	if got := uint32(p.Uint64(0x1200)); got != 17 {
		t.Fatalf("SO_PEERCRED pid = %d", got)
	}
	checkCall(t, p, -92, 209, 0, 1, 9999, 0x1200, 0x1100)
	checkCall(t, p, -92, 208, 0, 1, 3, 0x1200, 4)
	for _, test := range []struct{ option, value, want uint32 }{
		{7, 0, 4608}, {7, 8192, 16384}, {8, 0, 2304}, {8, 8192, 16384},
		{7, 1 << 28, 8 << 20}, {8, 1 << 28, 8 << 20}, {18, 0, 1}, {18, 8, 8},
	} {
		p.Put32(0x1200, test.value)
		checkCall(t, p, 0, 208, 0, 1, uint64(test.option), 0x1200, 4)
		checkCall(t, p, 0, 209, 0, 1, uint64(test.option), 0x1200, 0x1100)
		if got := uint32(p.Uint64(0x1200)); got != test.want {
			t.Fatalf("option %d set %d = %d, want %d", test.option, test.value, got, test.want)
		}
	}
}

func TestUnixConnect(t *testing.T) {
	p := asyncSocketTask(t)
	name := append([]byte{afUnix, 0}, []byte("/tmp/guest.sock\x00")...)
	p.Write(0x1100, name)
	l := socketOp(t, p, 198, afUnix, sockStream, 0)
	socketOp(t, p, 200, l, 0x1100, uint64(len(name)))
	socketOp(t, p, 201, l, 1)
	checkCall(t, p, 0, 25, l, 8, uint64(p.ID))
	checkCall(t, p, 0, 25, l, 4, asyncIO)
	a := socketOp(t, p, 198, afUnix, sockStream, 0)
	socketOp(t, p, 203, a, 0x1100, 110) // sockaddr_un with trailing padding
	if p.Pending != 1<<(29-1) {
		t.Fatal("missing listener SIGIO")
	}
	b := socketOp(t, p, 242, l, 0, 0, nonblock|cloexec)
	if got := p.socketIO(p.fds[int(b)], 0x1200, 1, false); got != -11 || !p.clo[int(b)] {
		t.Fatalf("accept4: %d", got)
	}
	p.Write(0x1200, []byte("abc"))
	socketOp(t, p, 206, a, 0x1200, 3)
	checkCall(t, p, 0, 29, b, 0x541b, 0x1300)
	if n := uint32(p.Uint64(0x1300)); n != 3 {
		t.Fatalf("FIONREAD = %d", n)
	}
	if socketOp(t, p, 207, b, 0x1400, 2, msgPeek) != 2 || socketOp(t, p, 207, b, 0x1400, 3) != 3 {
		t.Fatal("peek consumed bytes")
	}
	checkCall(t, p, 0, 29, b, 0x541b, 0x1300)
	if n := uint32(p.Uint64(0x1300)); n != 0 {
		t.Fatalf("FIONREAD after recv = %d", n)
	}
}

func TestVsockBothDirections(t *testing.T) {
	p := socketTask(t, nil)
	l, err := p.ListenVsock(3000)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	p.words(0x1100, afVsock|3000<<32, 2)
	a := socketOp(t, p, 198, afVsock, sockStream, 0)
	socketOp(t, p, 203, a, 0x1100, 16)
	host, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	host.SetDeadline(time.Now().Add(2 * time.Second))
	p.Write(0x1200, []byte("msg"))
	socketOp(t, p, 206, a, 0x1200, 3)
	var data [3]byte
	if _, e := io.ReadFull(host, data[:]); e != nil || string(data[:]) != "msg" {
		t.Fatalf("guest to host %q %v", data, e)
	}
	b := socketOp(t, p, 198, afVsock, sockStream, 0)
	p.words(0x1100, afVsock|5000<<32, 0xffffffff)
	socketOp(t, p, 200, b, 0x1100, 16)
	socketOp(t, p, 201, b, 1)
	client, err := p.DialVsock(t.Context(), 5000)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(2 * time.Second))
	c := socketOp(t, p, 202, b)
	if _, e := client.Write([]byte("ack")); e != nil {
		t.Fatal(e)
	}
	if socketOp(t, p, 207, c, 0x1300, 8) != 3 {
		t.Fatal("short receive")
	}
	p.Read(0x1300, data[:])
	if string(data[:]) != "ack" {
		t.Fatalf("host to guest %q", data)
	}
}

func TestGuestUDP(t *testing.T) {
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	udp.SetDeadline(time.Now().Add(3 * time.Second))
	p := socketTask(t, &network.Config{HostLoopback: true})
	fd := socketOp(t, p, 198, afInet, sockDgram, 0)
	addr := make([]byte, 16)
	le.PutUint16(addr, afInet)
	binary.BigEndian.PutUint16(addr[2:], uint16(udp.LocalAddr().(*net.UDPAddr).Port))
	copy(addr[4:], []byte{10, 0, 2, 2})
	p.Write(0x1100, addr)
	p.Write(0x1200, []byte("echo"))
	socketOp(t, p, 206, fd, 0x1200, 4, 0, 0x1100, 16)
	var data [8]byte
	n, peer, err := udp.ReadFromUDP(data[:])
	if err != nil || string(data[:n]) != "echo" {
		t.Fatalf("udp send %s %v", data, err)
	}
	if _, err = udp.WriteToUDP([]byte("reply"), peer); err != nil {
		t.Fatal(err)
	}
	for _, flags := range []uint64{msgPeek, msgPeek | msgTrunc} {
		p.words(0x1700, 0x1500, 16, 0, 0, 0, 0, 0)
		want := uint64(0)
		if flags&msgTrunc != 0 {
			want = 5
		}
		if got := socketOp(t, p, 212, fd, 0x1700, flags); got != want || p.Uint64(0x1730) != msgTrunc {
			t.Fatalf("zero UDP peek: %d flags %#x", got, p.Uint64(0x1730))
		}
		var source [16]byte
		if !p.Read(0x1500, source[:]) || source != [16]byte(addr) {
			t.Fatalf("peek address %x", source)
		}
	}
	p.Put32(0x1600, 16)
	if socketOp(t, p, 207, fd, 0x1300, 8, 0, 0x1500, 0x1600) != 5 {
		t.Fatal("reply size")
	}
	p.Read(0x1300, data[:])
	var sender [16]byte
	p.Read(0x1500, sender[:])
	if string(data[:5]) != "reply" || sender != [16]byte(addr) {
		t.Fatalf("reply %x from %x", data, sender)
	}
	for _, counter := range []string{"tx_bytes", "rx_bytes"} {
		value := p.virtual("/sys/class/net/eth0/statistics/" + counter)
		if n, err := strconv.Atoi(strings.TrimSpace(string(value))); err != nil || n < 4 {
			t.Fatalf("eth0 %s = %q", counter, value)
		}
	}
}

func TestSocketOutputLength(t *testing.T) {
	p := notificationTask(t)
	checkCall(t, p, 0, 198, afUnix, sockDgram, 0)
	checkCall(t, p, -14, 204, 0, 0, 0)
	p.Put32(0x1100, ^uint32(0))
	checkCall(t, p, -22, 204, 0, 0x1200, 0x1100)
	checkCall(t, p, -22, 209, 0, 1, 3, 0x1200, 0x1100)
	p.Put32(0x1100, 1)
	checkCall(t, p, 0, 204, 0, 0x1200, 0x1100)
	if p.Uint64(0x1100) != 2 || p.Uint64(0x1200) != afUnix {
		t.Fatal("truncated socket name lost full length")
	}
	p.Put32(0x1100, 1)
	checkCall(t, p, 0, 209, 0, 1, 3, 0x1200, 0x1100)
	if p.Uint64(0x1100) != 1 || p.Uint64(0x1200) != sockDgram {
		t.Fatal("truncated SO_TYPE should report one byte")
	}
}

func TestMQThreadNotification(t *testing.T) {
	p := notificationTask(t)
	p.Write(0x1000, []byte("queue\x00"))
	checkCall(t, p, 0, 180, 0x1000, 0x42, 0600)
	checkCall(t, p, 1, 198, afNetlink, sockRaw|nonblock, 0)
	p.words(0x1100, 0, 255<<32)
	checkCall(t, p, -22, 184, 0, 0x1100)
	p.words(0x1100, 0, 2<<32|1)
	checkCall(t, p, -14, 184, 0, 0x1100)
	p.Put64(0x1100, 0x1200)
	p.Put64(0x1200, 42)
	checkCall(t, p, 0, 184, 0, 0x1100)
	checkCall(t, p, -16, 184, 0, 0x1100)
	p.Put64(0x1200, 43)
	checkCall(t, p, 0, 182, 0, 0x1200, 1, 0)
	checkCall(t, p, 32, 63, 1, 0x1300, 32)
	if p.Uint64(0x1300) != 42 || p.Uint64(0x1318) != 1<<56 {
		t.Fatal("missing NOTIFY_WOKENUP cookie")
	}
	checkCall(t, p, 0, 184, 0, 0x1100)
	checkCall(t, p, 0, 57, 0)
	checkCall(t, p, 32, 63, 1, 0x1300, 32)
	if p.Uint64(0x1300) != 43 || p.Uint64(0x1318) != 2<<56 {
		t.Fatal("missing NOTIFY_REMOVED cookie")
	}
	checkCall(t, p, -11, 63, 1, 0x1300, 32)
}
