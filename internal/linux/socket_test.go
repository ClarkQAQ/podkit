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
