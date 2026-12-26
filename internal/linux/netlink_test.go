package linux

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"maps"
	"net/netip"
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit/internal/testguest"
	"github.com/ClarkQAQ/podkit/internal/vfs"
	"github.com/ClarkQAQ/podkit/network"
)

func netlinkDump(t *testing.T, p *task, fd uint64, kind uint16, seq uint32, family byte) [][]byte {
	t.Helper()
	// musl sends an unconnected request with a padded rtgenmsg.
	req := make([]byte, 20)
	le.PutUint32(req, 20)
	le.PutUint16(req[4:], kind)
	le.PutUint16(req[6:], 0x301)
	le.PutUint32(req[8:], seq)
	req[16] = family
	p.Write(0x1000, req)
	if socketOp(t, p, 206, fd, 0x1000, 20) != 20 {
		t.Fatal("short netlink send")
	}
	p.Put32(0x1100, 12)
	socketOp(t, p, 204, fd, 0x1200, 0x1100)
	port := uint32(p.Uint64(0x1204))
	if port == 0 {
		t.Fatal("missing netlink port")
	}
	var rows [][]byte
	for {
		n := socketOp(t, p, 207, fd, 0x2000, 4096, msgDontwait, 0x1200, 0x1100)
		if uint32(p.Uint64(0x1100)) != 12 || uint32(p.Uint64(0x1200)) != afNetlink || p.Uint64(0x1204) != 0 {
			t.Fatal("unexpected netlink sender")
		}
		b := make([]byte, n)
		if !p.Read(0x2000, b) || n < 16 || le.Uint32(b) != uint32(n) || le.Uint16(b[6:]) != 2 || le.Uint32(b[8:]) != seq || le.Uint32(b[12:]) != port {
			t.Fatalf("invalid netlink message %x", b)
		}
		if le.Uint16(b[4:]) == nlmsgDone {
			if p.fds[int(fd)].sock.poll(1) != 0 {
				t.Fatal("extra response after NLMSG_DONE")
			}
			return rows
		}
		if le.Uint16(b[4:]) != kind-2 {
			t.Fatalf("unexpected reply %x", b)
		}
		rows = append(rows, b[16:])
	}
}

func netlinkAttrs(t *testing.T, data []byte) map[uint16][]byte {
	t.Helper()
	attrs := make(map[uint16][]byte)
	for len(data) > 0 {
		n := int(le.Uint16(data))
		next := (n + 3) &^ 3
		if n < 4 || next > len(data) {
			t.Fatalf("malformed attribute %x", data)
		}
		attrs[le.Uint16(data[2:])] = data[4:n]
		data = data[next:]
	}
	return attrs
}

func TestNetlinkGetifaddrs(t *testing.T) {
	for _, mode := range []string{"off", "direct"} {
		t.Run(mode, func(t *testing.T) {
			var cfg *network.Config
			want := map[string]string{"127.0.0.1/8": "lo", "::1/128": "lo"}
			if mode == "direct" {
				cfg = &network.Config{Mode: network.Direct}
				want["10.0.2.15/32"] = "eth0"
			}
			p := socketTask(t, cfg)
			fd := socketOp(t, p, 198, afNetlink, sockRaw|cloexec, 0)
			links := make(map[uint32]string)
			for _, b := range netlinkDump(t, p, fd, rtmGetLink, 1, 0) {
				attrs := netlinkAttrs(t, b[16:])
				name := string(bytes.TrimSuffix(attrs[3], []byte{0}))
				flags := le.Uint32(b[8:])
				if flags&0x41 != 0x41 || (flags&8 != 0) != (name == "lo") || len(attrs[1]) != 6 || le.Uint32(attrs[4]) == 0 {
					t.Fatalf("invalid interface %q: %x", name, b)
				}
				links[le.Uint32(b[4:])] = name
			}
			got := make(map[string]string)
			for _, b := range netlinkDump(t, p, fd, rtmGetAddr, 2, 0) {
				attrs := netlinkAttrs(t, b[8:])
				ip, ok := netip.AddrFromSlice(attrs[1])
				if !ok || (b[0] == afInet) != ip.Is4() {
					t.Fatalf("invalid address %x", b)
				}
				got[netip.PrefixFrom(ip, int(b[1])).String()] = links[le.Uint32(b[4:])]
			}
			if len(links) != len(want)-1 || !maps.Equal(got, want) {
				t.Fatalf("links %v addresses %v, want %v", links, got, want)
			}
			if rows := netlinkDump(t, p, fd, rtmGetAddr, 3, afInet6); len(rows) != 1 || rows[0][0] != afInet6 {
				t.Fatalf("IPv6 dump %x", rows)
			}
		})
	}
}

func TestNetlinkBind(t *testing.T) {
	p := socketTask(t, nil)
	a := socketOp(t, p, 198, afNetlink, sockRaw, 0)
	b := socketOp(t, p, 198, afNetlink, sockDgram, 0)
	p.Write(0x1000, netlinkAddr(42))
	socketOp(t, p, 200, a, 0x1000, 12)
	diag := socketOp(t, p, 198, afNetlink, sockRaw, netlinkSockDiag)
	socketOp(t, p, 200, diag, 0x1000, 12)
	if r := p.socketcall(200, [6]uint64{b, 0x1000, 12}); r != -98 {
		t.Fatalf("duplicate bind returned %d", r)
	}
	p.closefd(int(a))
	socketOp(t, p, 200, b, 0x1000, 12)
	if r := p.socketcall(206, [6]uint64{b, 0x1000, 12}); r != -22 {
		t.Fatalf("short request returned %d", r)
	}
}

func TestNetlinkInetDiag(t *testing.T) {
	p := notificationTask(t)
	const addr, out = 0x1100, 0x1300
	for fd, port := range []uint16{80, 8080, 8081} {
		p.Write(addr, inetBytes(afInet, guestLoopback(port)))
		checkCall(t, p, int64(fd), 198, afInet, sockStream)
		checkCall(t, p, 0, 200, uint64(fd), addr, 16)
		if port != 8081 {
			checkCall(t, p, 0, 201, uint64(fd), 8)
		}
	}
	checkCall(t, p, 3, 23, 0) // dup must not add a second row
	const fd = 4
	checkCall(t, p, fd, 198, afNetlink, sockRaw, netlinkSockDiag)
	req := make([]byte, 72)
	le.PutUint16(req[4:], sockDiagByFamily)
	le.PutUint16(req[6:], 0x301)
	le.PutUint32(req[8:], 123456)
	req[16], req[17] = afInet, 6
	le.PutUint32(req[20:], 0x480)
	send := func(req []byte, result int64) {
		t.Helper()
		le.PutUint32(req, uint32(len(req)))
		p.Write(addr, req)
		checkCall(t, p, result, 206, fd, addr, uint64(len(req)))
	}
	row := func(port uint16, id int) {
		t.Helper()
		checkCall(t, p, 88, 207, fd, out, 128, msgDontwait)
		var b [88]byte
		if !p.Read(out, b[:]) || le.Uint16(b[4:]) != sockDiagByFamily || le.Uint32(b[8:]) != 123456 ||
			b[16] != afInet || b[17] != 10 || binary.BigEndian.Uint16(b[20:]) != port ||
			[4]byte(b[24:]) != [4]byte{127, 0, 0, 1} || le.Uint32(b[76:]) != 8 || le.Uint32(b[84:]) != uint32(p.fds[id].sock.inode) {
			t.Fatalf("unexpected diagnostic row %x", b)
		}
	}
	done := func() {
		t.Helper()
		checkCall(t, p, 20, 207, fd, out, 128, msgDontwait)
		if uint16(p.Uint64(out+4)) != nlmsgDone {
			t.Fatal("missing NLMSG_DONE")
		}
	}
	send(req, 72)
	row(80, 0)
	row(8080, 1)
	done()
	// Debian ss leaves nonzero padding in the second inet_diag_hostcond.
	filter := netlinkAttr(req, 1, []byte{7, 16, 20, 0, 0, 0, 2, 0, 80, 0, 0, 0, 0, 0, 0, 0})
	send(filter, 92)
	row(80, 0)
	done()
	le.PutUint32(filter[84:], 8081)
	send(filter, 92)
	done()
	filter[76] = 8 // unsupported destination condition must fall back
	send(filter, -95)
	if table := p.procNetwork("tcp"); bytes.Contains(table, []byte(":1F91 ")) || bytes.Count(table, []byte("\n")) != 3 {
		t.Fatalf("unexpected fallback TCP sockets: %s", table)
	}
	send(req[:68], -22)
	checkCall(t, p, -11, 207, fd, out, 128, msgDontwait)
}

func TestInterfaceTxQueueLen(t *testing.T) {
	p := socketTask(t, &network.Config{Mode: network.Direct})
	nl := socketOp(t, p, 198, afNetlink, sockRaw, 0)
	fd := socketOp(t, p, 198, afInet, sockDgram, 0)
	want := map[string]uint32{"lo": 0, "eth0": 256}
	for _, b := range netlinkDump(t, p, nl, rtmGetLink, 1, 0) {
		attrs := netlinkAttrs(t, b[16:])
		name := string(bytes.TrimSuffix(attrs[3], []byte{0}))
		n, ok := want[name]
		if !ok || len(attrs[13]) != 4 || le.Uint32(attrs[13]) != n {
			t.Fatalf("%s IFLA_TXQLEN: %x", name, attrs[13])
		}
		delete(want, name)
		p.Write(0x1000, attrs[3])
		p.Put32(0x1010, 0xffffffff)
		checkCall(t, p, 0, 29, fd, 0x8942, 0x1000)
		if got := uint32(p.Uint64(0x1010)); got != n {
			t.Fatalf("%s SIOCGIFTXQLEN: got %d, want %d", name, got, n)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing interfaces: %v", want)
	}
	p.Write(0x1000, []byte("missing\x00"))
	checkCall(t, p, -19, 29, fd, 0x8942, 0x1000)
	checkCall(t, p, -14, 29, fd, 0x8942, 0x9000)
}

func TestInterfaceQueries(t *testing.T) {
	p := socketTask(t, &network.Config{Mode: network.Direct})
	unix := socketOp(t, p, 198, afUnix, sockDgram)
	inet := socketOp(t, p, 198, afInet, sockDgram)
	p.Write(0x1000, []byte("eth0\x00"))
	checkCall(t, p, 0, 29, unix, 0x8933, 0x1000)
	if p.Uint64(0x1010) != 2 {
		t.Fatal("SIOCGIFINDEX on AF_UNIX")
	}
	p.Put64(0x1000, 0)
	checkCall(t, p, 0, 29, unix, 0x8910, 0x1000)
	if name, _ := p.String(0x1000); name != "eth0" {
		t.Fatal(name)
	}
	for op, want := range map[uint64]uint64{
		0x8913: 0x1043, 0x8915: 0x0f02000a00000002, 0x8917: 0x0f02000a00000002,
		0x8919: 2, 0x891b: 0xffffffff00000002, 0x8921: 1500, 0x8927: 0x5634120054520001,
	} {
		checkCall(t, p, 0, 29, inet, op, 0x1000)
		if got := p.Uint64(0x1010); got != want {
			t.Fatalf("ioctl %#x: got %#x, want %#x", op, got, want)
		}
	}
	p.words(0x1000, 0, 0)
	checkCall(t, p, 0, 29, inet, 0x8912, 0x1000)
	if p.Uint64(0x1000) != 80 {
		t.Fatal("SIOCGIFCONF size")
	}
	p.words(0x1000, 79, 0x1100)
	checkCall(t, p, 0, 29, inet, 0x8912, 0x1000)
	if p.Uint64(0x1000) != 40 || p.Uint64(0x1110) != 0x0100007f00000002 {
		t.Fatal("partial SIOCGIFCONF record")
	}
	p.Put32(0x1000, 80)
	checkCall(t, p, 0, 29, inet, 0x8912, 0x1000)
	if p.Uint64(0x1000) != 80 || p.Uint64(0x1138) != 0x0f02000a00000002 {
		t.Fatal("missing eth0 record")
	}
	p.words(0x1000, 40, 0x9000)
	checkCall(t, p, -14, 29, inet, 0x8912, 0x1000)
}

func TestAlpineInterfaceQueries(t *testing.T) {
	fs, err := vfs.Load(testguest.Open(t))
	if err != nil {
		t.Fatal(err)
	}
	k, err := New(t.Context(), fs, Options{Network: &network.Config{Mode: network.Direct}})
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	const script = "ip -4 addr show dev eth0 && ifconfig eth0 && ifconfig && ip -4 route show && ip route get 10.0.2.1 && route -n"
	p, err := k.Spawn(ctx, Command{Path: "sh", Args: []string{"-c", script}})
	if err != nil {
		t.Fatal(err)
	}
	p.Stdin.Close()
	exit, err := p.Wait()
	out, _ := io.ReadAll(p.Stdout)
	stderr, _ := io.ReadAll(p.Stderr)
	if err != nil || exit.ExitCode != 0 || bytes.Count(out, []byte("inet addr:10.0.2.15")) != 2 {
		t.Fatalf("exit %+v err %v stdout %q stderr %q", exit, err, out, stderr)
	}
	for _, want := range []string{"10.0.2.15/32", "127.0.0.1", "default dev eth0", "10.0.2.1 dev eth0", "Kernel IP routing table"} {
		if !bytes.Contains(out, []byte(want)) {
			t.Fatalf("missing %q in %s", want, out)
		}
	}
}
