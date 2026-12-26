package network

import (
	"context"
	"errors"
	"sync"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/loopback"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/raw"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// GuestTXQueueLen is the capacity of the guest Ethernet transmit queue.
const GuestTXQueueLen = 256

// Guest gives each guest a private network namespace. Its loopback works
// independently of whether a gateway is attached.
type Guest struct {
	*stack.Stack
	Gateway *Gateway
	link    *channel.Endpoint
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

func OpenGuest(ctx context.Context, cfg *Config) (*Guest, error) {
	ctx, cancel := context.WithCancel(ctx)
	g := &Guest{cancel: cancel, Stack: stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
		RawFactory:         raw.EndpointFactory{},
		HandleLocal:        true,
	})}
	if e := g.configure(ctx, cfg); e != nil {
		g.Close()
		return nil, e
	}
	return g, nil
}

func (g *Guest) configure(ctx context.Context, cfg *Config) error {
	if e := g.CreateNICWithOptions(1, loopback.New(), stack.NICOptions{Name: "lo"}); e != nil {
		return errors.New(e.String())
	}
	v4 := tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{127, 0, 0, 1}), PrefixLen: 8}
	v6 := tcpip.AddrFrom16([16]byte{15: 1}).WithPrefix()
	if e := g.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: v4}, stack.AddressProperties{}); e != nil {
		return errors.New(e.String())
	}
	if e := g.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv6.ProtocolNumber, AddressWithPrefix: v6}, stack.AddressProperties{}); e != nil {
		return errors.New(e.String())
	}
	g.SetRouteTable([]tcpip.Route{{Destination: v4.Subnet(), NIC: 1}, {Destination: v6.Subnet(), NIC: 1}})
	if cfg == nil {
		return nil
	}
	wake := make(chan struct{}, 1)
	gateway, err := New(*cfg, func() {
		select {
		case wake <- struct{}{}:
		default:
		}
	})
	if err != nil {
		return err
	}
	g.Gateway = gateway
	mtu := uint32(1500)
	if cfg.Tunnel != nil {
		mtu = 1280
	}
	g.link = channel.New(GuestTXQueueLen, mtu, "")
	if e := g.CreateNICWithOptions(2, g.link, stack.NICOptions{Name: "eth0"}); e != nil {
		return errors.New(e.String())
	}
	addr := tcpip.AddrFrom4(gateway.guestAddress()).WithPrefix()
	a := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: addr}
	if e := g.AddProtocolAddress(2, a, stack.AddressProperties{}); e != nil {
		return errors.New(e.String())
	}
	g.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 2})
	g.wg.Go(func() {
		for {
			p := g.link.ReadContext(ctx)
			if p == nil {
				return
			}
			v := p.ToView()
			gateway.Send(ethernet(0x0800, v.AsSlice(), gatewayMAC))
			v.Release()
			p.DecRef()
		}
	})
	g.wg.Go(func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-wake:
				for size := gateway.RxLen(); size != 0; size = gateway.RxLen() {
					frame := make([]byte, size)
					if gateway.Receive(frame) < 14 {
						continue
					}
					p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame[14:])})
					g.link.InjectInbound(ipv4.ProtocolNumber, p)
					p.DecRef()
				}
			}
		}
	})
	return nil
}

func (g *Guest) Close() {
	g.cancel()
	g.wg.Wait()
	if g.Gateway != nil {
		g.Gateway.Close()
	}
	g.Stack.Close()
	if g.link != nil {
		g.link.Close()
	}
	g.Stack.Wait()
}
