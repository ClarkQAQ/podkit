package linux

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// PublishedPort owns one host listener and all its forwarded connections.
type PublishedPort struct {
	addr   net.Addr
	cancel context.CancelFunc
	done   chan struct{}
	err    error
}

func (p *PublishedPort) Addr() net.Addr { return p.addr }

// Close stops accepting clients and waits for active forwarding to stop.
func (p *PublishedPort) Close() error {
	p.cancel()
	<-p.done
	return p.err
}

func (k *Kernel) Publish(network, hostAddr string, guestPort uint16) (*PublishedPort, error) {
	if guestPort == 0 {
		return nil, errors.New("missing guest port")
	}
	if network != "tcp" && network != "udp" {
		return nil, net.UnknownNetworkError(network)
	}
	// Close cancels k.ctx before taking the same lock and waiting for publishers.
	k.mu.Lock()
	g, err := k.internet()
	if err == nil {
		k.publishing.Add(1)
	}
	k.mu.Unlock()
	if err != nil {
		return nil, err
	}

	var lc net.ListenConfig
	var listener io.Closer
	if network == "tcp" {
		listener, err = lc.Listen(k.ctx, network, hostAddr)
	} else {
		listener, err = lc.ListenPacket(k.ctx, network, hostAddr)
	}
	if err != nil {
		k.publishing.Done()
		return nil, err
	}

	ctx, cancel := context.WithCancel(k.ctx)
	p := &PublishedPort{done: make(chan struct{}), cancel: cancel}
	target := guestLoopback(guestPort)
	var wg sync.WaitGroup
	switch l := listener.(type) {
	case *net.TCPListener:
		p.addr = l.Addr()
		wg.Go(func() {
			defer cancel()
			forwardTCP(ctx, &wg, l, g.Stack, target)
		})
	case *net.UDPConn:
		p.addr = l.LocalAddr()
		wg.Go(func() {
			defer cancel()
			forwardUDP(ctx, &wg, l, g.Stack, target, 2*time.Minute)
		})
	}
	go func() {
		defer k.publishing.Done()
		<-ctx.Done()
		p.err = listener.Close()
		wg.Wait()
		close(p.done)
	}()
	if ctx.Err() != nil {
		p.Close()
		return nil, net.ErrClosed
	}
	return p, nil
}

func forwardTCP(ctx context.Context, wg *sync.WaitGroup, l *net.TCPListener, s *stack.Stack, target tcpip.FullAddress) {
	for {
		client, err := l.AcceptTCP()
		if err != nil {
			return
		}
		wg.Go(func() {
			defer client.Close()
			guest, err := gonet.DialContextTCP(ctx, s, target, ipv4.ProtocolNumber)
			if err != nil {
				return
			}
			defer guest.Close()
			stop := context.AfterFunc(ctx, func() {
				client.Close()
				guest.Close()
			})
			defer stop()
			var relay sync.WaitGroup
			relay.Go(func() { copyTCP(guest, client) })
			copyTCP(client, guest)
			relay.Wait()
		})
	}
}

type tcpWriter interface {
	io.WriteCloser
	CloseWrite() error
}

func copyTCP(dst tcpWriter, src io.Reader) {
	if _, err := io.Copy(dst, src); err != nil {
		dst.Close()
		return
	}
	dst.CloseWrite()
}

func forwardUDP(ctx context.Context, wg *sync.WaitGroup, l *net.UDPConn, s *stack.Stack, target tcpip.FullAddress, idle time.Duration) {
	var mu sync.Mutex
	clients := make(map[netip.AddrPort]*gonet.UDPConn)
	buf := make([]byte, 65535)
	for {
		n, src, err := l.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		mu.Lock()
		c := clients[src]
		if c == nil {
			c, err = gonet.DialUDP(s, nil, &target, ipv4.ProtocolNumber)
			if err != nil {
				mu.Unlock()
				continue
			}
			clients[src] = c
			wg.Go(func() {
				udpReplies(ctx, l, src, c, idle)
				mu.Lock()
				delete(clients, src)
				mu.Unlock()
				c.SetDeadline(time.Time{})
				c.Close()
			})
		}
		c.SetDeadline(time.Now().Add(idle))
		mu.Unlock()
		if _, err := c.Write(buf[:n]); err != nil {
			c.Close()
		}
	}
}

func udpReplies(ctx context.Context, l *net.UDPConn, src netip.AddrPort, c *gonet.UDPConn, idle time.Duration) {
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	reply := make([]byte, 65535)
	for {
		n, err := c.Read(reply)
		if err != nil {
			return
		}
		c.SetDeadline(time.Now().Add(idle))
		if _, err := l.WriteToUDPAddrPort(reply[:n], src); err != nil {
			return
		}
	}
}
