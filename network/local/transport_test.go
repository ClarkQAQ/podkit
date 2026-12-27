package local

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"

	"github.com/ClarkQAQ/podkit/internal/filelock"
	"github.com/ClarkQAQ/podkit/network"
	"github.com/ClarkQAQ/podkit/storage"
)

func transportPair(t *testing.T) (storage.Home, *Endpoint, *Endpoint) {
	t.Helper()
	home := storage.Home(t.TempDir())
	if _, err := Create(home, "mesh"); err != nil {
		t.Fatal(err)
	}
	a, err := Join(home, "mesh", "client")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	b, err := Join(home, "mesh", "Web", "API")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	return home, a, b
}

func TestTransportGuests(t *testing.T) {
	testTransportGuests(t, false)
}

func TestSecondaryInterface(t *testing.T) {
	testTransportGuests(t, true)
}

func testTransportGuests(t *testing.T, secondary bool) {
	home, a, b := transportPair(t)
	open := func(t *testing.T, tr *Endpoint) *network.Guest {
		t.Helper()
		cfg := &network.Config{Tunnel: tr}
		if secondary && tr == a {
			if _, err := CreateSubnet(home, "front", netip.MustParsePrefix("172.22.16.0/20")); err != nil {
				t.Fatal(err)
			}
			front, err := Join(home, "front", "client", "public")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { front.Close() })
			cfg.Tunnel = front
			cfg.ExtraTunnels = []network.SubnetTunnel{tr}
		}
		g, err := network.OpenGuest(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(g.Close)
		return g
	}
	client, server := open(t, a), open(t, b)
	target := tcpip.FullAddress{Addr: tcpip.AddrFrom4(b.Address().As4()), Port: 8080}
	t.Run("DNS", func(t *testing.T) {
		resolver := &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
			dns := tcpip.FullAddress{Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 3}), Port: 53}
			return gonet.DialUDP(client.Stack, nil, &dns, ipv4.ProtocolNumber)
		}}
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		for _, name := range []string{"web.", "api.", "WEB.Mesh.", "Api.mesh."} {
			ips, err := resolver.LookupNetIP(ctx, "ip4", name)
			if err != nil || !slices.Equal(ips, []netip.Addr{b.Address()}) {
				t.Fatalf("resolve %s: %v, %v", name, ips, err)
			}
		}
		if secondary {
			ips, err := resolver.LookupNetIP(ctx, "ip4", "public.front.")
			if err != nil || len(ips) != 1 || ips[0].String() != "172.22.16.2" {
				t.Fatalf("primary interface resolution: %v, %v", ips, err)
			}
			if ips, _, err := b.LookupIPv4(ctx, "public"); len(ips) != 0 || err != nil {
				t.Fatalf("alias escaped its network: %v, %v", ips, err)
			}
		}
		for name, want := range map[string]bool{"unknown": true, "missing.mesh": true, "example.com": false} {
			if ips, handled, err := a.LookupIPv4(ctx, name); err != nil || handled != want || len(ips) != 0 {
				t.Fatalf("resolve %s: %v, handled=%v, %v", name, ips, handled, err)
			}
		}
	})
	t.Run("TCP", func(t *testing.T) {
		ln, err := gonet.ListenTCP(server.Stack, tcpip.FullAddress{Port: target.Port}, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		c, err := gonet.DialContextTCP(ctx, client.Stack, target, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		s, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		deadline, _ := ctx.Deadline()
		c.SetDeadline(deadline)
		s.SetDeadline(deadline)
		if src := s.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap(); src != a.Address() {
			t.Fatalf("unexpected source %s", src)
		}
		payload := bytes.Repeat([]byte("podkit"), 1024)
		out := make([]byte, len(payload))
		for _, pair := range [][2]net.Conn{{c, s}, {s, c}} {
			if _, err := pair[0].Write(payload); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(pair[1], out); err != nil || !bytes.Equal(out, payload) {
				t.Fatalf("TCP receive: %v", err)
			}
		}
	})
	t.Run("UDP", func(t *testing.T) {
		s, err := gonet.DialUDP(server.Stack, &target, nil, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		c, err := gonet.DialUDP(client.Stack, nil, &target, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		deadline := time.Now().Add(3 * time.Second)
		c.SetDeadline(deadline)
		s.SetDeadline(deadline)
		if _, err := c.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		var buf [16]byte
		n, src, err := s.ReadFrom(buf[:])
		if err != nil || string(buf[:n]) != "ping" || src.(*net.UDPAddr).AddrPort().Addr().Unmap() != a.Address() {
			t.Fatalf("UDP request from %v: %q, %v", src, buf[:n], err)
		}
		if _, err := s.WriteTo([]byte("pong"), src); err != nil {
			t.Fatal(err)
		}
		if n, err := c.Read(buf[:]); err != nil || string(buf[:n]) != "pong" {
			t.Fatalf("UDP response: %q, %v", buf[:n], err)
		}
		t.Run("Isolation", func(t *testing.T) {
			if _, err := Create(home, "other"); err != nil {
				t.Fatal(err)
			}
			other, err := Join(home, "other", "client")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { other.Close() })
			if !slices.Equal(other.Routes(), []netip.Prefix{pool}) {
				t.Fatalf("local traffic can escape via the host: %v", other.Routes())
			}
			outside, err := gonet.DialUDP(open(t, other).Stack, nil, &target, ipv4.ProtocolNumber)
			if err != nil {
				t.Fatal(err)
			}
			defer outside.Close()
			if _, err := outside.Write([]byte("cross-network")); err != nil {
				t.Fatal(err)
			}
			s.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			_, _, err = s.ReadFrom(buf[:])
			if e, ok := err.(net.Error); !ok || !e.Timeout() {
				t.Fatalf("expected no cross-network packet, got %v", err)
			}
		})
	})
}

func TestTransportLeaseChange(t *testing.T) {
	home, a, old := transportPair(t)
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	if ips, _, err := a.LookupIPv4(t.Context(), "web"); len(ips) != 0 || err != nil {
		t.Fatalf("offline peer: %v, %v", ips, err)
	}
	b, err := Join(home, "mesh", "Web", "API")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	got := make(chan byte, 4)
	b.SetReceiver(func(p []byte) { got <- p[1] })
	packet := [20]byte{0x45, 0, 0, 20}
	copy(packet[12:16], a.Address().AsSlice())
	copy(packet[16:20], b.Address().AsSlice())

	// Simulate the host reassigning the previous socket's UDP port.
	stale := b.self
	stale.token = old.self.token
	a.mu.Lock()
	a.peers[stale.Address] = stale
	a.expires = time.Now().Add(time.Minute)
	a.mu.Unlock()
	a.SendIPv4(packet[:])
	if ips, _, err := a.LookupIPv4(t.Context(), "api"); !slices.Equal(ips, []netip.Addr{b.Address()}) || err != nil {
		t.Fatalf("restarted peer: %v, %v", ips, err)
	}
	packet[1] = 1
	a.SendIPv4(packet[:])
	select {
	case v := <-got:
		if v != 1 {
			t.Fatal("delivered a packet for an expired lease")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("missing packet for current lease")
	}
}

func TestCachedLookupValidatesLease(t *testing.T) {
	home, a, old := transportPair(t)
	lookup := func(want netip.Addr) {
		t.Helper()
		ips, ok, err := a.LookupIPv4(t.Context(), "Api.Mesh.")
		if err != nil || !ok || !slices.Equal(ips, []netip.Addr{want}) {
			t.Fatalf("want %v, got %v, %v, %v", want, ips, ok, err)
		}
	}
	lookup(old.Address())
	// A valid cached peer can be resolved while another network is changing.
	done := make(chan error, 1)
	err := withLock(home.Path("networks"), func() error {
		go func() {
			ips, ok, err := a.LookupIPv4(t.Context(), "web")
			if err == nil && (!ok || !slices.Equal(ips, []netip.Addr{old.Address()})) {
				err = fmt.Errorf("cached peer: %v, %t", ips, ok)
			}
			done <- err
		}()
		select {
		case err := <-done:
			return err
		case <-time.After(3 * time.Second):
			return fmt.Errorf("cached lookup took the network lock")
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = old.Close(); err != nil {
		t.Fatal(err)
	}
	next, err := JoinContainer(home, "mesh", "new", netip.MustParseAddr("10.89.1.42"), "api")
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	lookup(next.Address())
	if ips, _, err := a.LookupIPv4(t.Context(), "web"); len(ips) != 0 || err != nil {
		t.Fatalf("stale name: %v, %v", ips, err)
	}
}

func TestCloseDuringLeaseProbe(t *testing.T) {
	_, _, peer := transportPair(t)
	probe, err := filelock.OpenLease(peer.lease.Name())
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	if free, err := filelock.TrySharedLease(probe); err != nil || free {
		t.Fatalf("active lease: free=%v err=%v", free, err)
	}
	if err := peer.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestCachedLookupAfterCrash(t *testing.T) {
	_, a, old := transportPair(t)
	if ips, _, err := a.LookupIPv4(t.Context(), "api"); err != nil || len(ips) != 1 {
		t.Fatal(ips, err)
	}
	// Leave the lease file behind, as a worker that exited without cleanup would.
	if err := old.lease.Close(); err != nil {
		t.Fatal(err)
	}
	if ips, _, err := a.LookupIPv4(t.Context(), "api"); err != nil || len(ips) != 0 {
		t.Fatalf("abandoned lease: %v, %v", ips, err)
	}
}
