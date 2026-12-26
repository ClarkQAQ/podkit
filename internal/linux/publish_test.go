package linux

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit/internal/vfs"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

func TestPublishUDP(t *testing.T) {
	k, err := New(t.Context(), vfs.New(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	p, err := k.Publish("udp", "127.0.0.1:0", 7777)
	if err != nil {
		t.Fatal(err)
	}
	target := guestLoopback(7777)
	guest, err := gonet.DialUDP(k.netstack.Stack, &target, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer guest.Close()
	deadline := time.Now().Add(5 * time.Second)
	guest.SetDeadline(deadline)
	clients := make(map[string]net.Conn)
	for _, msg := range []string{"one", "two"} {
		c, err := net.Dial("udp", p.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(deadline)
		clients[msg] = c
	}
	buf := make([]byte, 32)
	peers := make(map[string]net.Addr)
	for range 2 {
		for msg, c := range clients {
			if _, err := c.Write([]byte(msg)); err != nil {
				t.Fatal(err)
			}
		}
		for range clients {
			n, peer, err := guest.ReadFrom(buf)
			if err != nil {
				t.Fatal(err)
			}
			msg := string(buf[:n])
			if clients[msg] == nil {
				t.Fatalf("unexpected datagram %q", msg)
			}
			if old := peers[msg]; old != nil && peer.String() != old.String() {
				t.Fatalf("source changed from %v to %v", old, peer)
			}
			peers[msg] = peer
		}
		if len(peers) != 2 || peers["one"].String() == peers["two"].String() {
			t.Fatalf("shared UDP sources %v", peers)
		}
		for msg, c := range clients {
			if _, err := guest.WriteTo([]byte(msg), peers[msg]); err != nil {
				t.Fatal(err)
			}
			n, err := c.Read(buf)
			if err != nil || string(buf[:n]) != msg {
				t.Fatalf("expected %q, got %q, %v", msg, buf[:n], err)
			}
		}
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestPublishUDPIdle(t *testing.T) {
	k, err := New(t.Context(), vfs.New(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	g, err := k.internet()
	if err != nil {
		t.Fatal(err)
	}
	target := guestLoopback(7788)
	guest, err := gonet.DialUDP(g.Stack, &target, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer guest.Close()
	guest.SetDeadline(time.Now().Add(3 * time.Second))
	initial := len(g.Stack.RegisteredEndpoints())
	l, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	var sessions, server sync.WaitGroup
	server.Go(func() { forwardUDP(ctx, &sessions, l, g.Stack, target, 30*time.Millisecond) })
	defer func() {
		cancel()
		l.Close()
		server.Wait()
		sessions.Wait()
	}()
	c, err := net.Dial("udp", l.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for range 2 {
		if _, err := c.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		var buf [4]byte
		if _, err := guest.Read(buf[:]); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for len(g.Stack.RegisteredEndpoints()) != initial {
			if time.Now().After(deadline) {
				t.Fatal("idle UDP session not released")
			}
			time.Sleep(time.Millisecond)
		}
	}
}

func TestPublishActiveClose(t *testing.T) {
	k, err := New(t.Context(), vfs.New(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	p, err := k.Publish("tcp", "127.0.0.1:0", 8080)
	if err != nil {
		t.Fatal(err)
	}
	l, err := gonet.ListenTCP(k.netstack.Stack, guestLoopback(8080), ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.Dial("tcp", p.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	guest, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer guest.Close()
	var wg sync.WaitGroup
	for range 3 {
		wg.Go(func() {
			if err := p.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if _, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("expected EOF, got %v", err)
	}
}
