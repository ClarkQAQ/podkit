package linux

import (
	"bytes"
	"maps"
	"net/netip"
	"testing"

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
	if r := p.socketcall(200, [6]uint64{b, 0x1000, 12}); r != -98 {
		t.Fatalf("duplicate bind returned %d", r)
	}
	p.closefd(int(a))
	socketOp(t, p, 200, b, 0x1000, 12)
	if r := p.socketcall(206, [6]uint64{b, 0x1000, 12}); r != -22 {
		t.Fatalf("short request returned %d", r)
	}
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
