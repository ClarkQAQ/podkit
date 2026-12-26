package network

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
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
	links   []*channel.Endpoint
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
	addr := netip.PrefixFrom(cfg.GuestAddress(), 32)
	if t, ok := cfg.Tunnel.(SubnetTunnel); ok && len(cfg.ExtraTunnels) > 0 {
		addr = netip.PrefixFrom(addr.Addr(), t.Subnet().Bits())
	}
	link, err := g.addLink(ctx, addr, mtu, func(data []byte) {
		gateway.Send(ethernet(0x0800, data, gatewayMAC))
	})
	if err != nil {
		return err
	}
	g.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 2})
	for _, t := range cfg.ExtraTunnels {
		if !t.Address().Is4() || !t.Subnet().Contains(t.Address()) {
			return fmt.Errorf("tunnel address %s outside IPv4 subnet %s", t.Address(), t.Subnet())
		}
		nic, err := g.addLink(ctx, netip.PrefixFrom(t.Address(), t.Subnet().Bits()), 1280, t.SendIPv4)
		if err != nil {
			return err
		}
		t.SetReceiver(func(data []byte) { injectIPv4(nic, append([]byte(nil), data...)) })
	}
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
					injectIPv4(link, frame[14:])
				}
			}
		}
	})
	return nil
}

func injectIPv4(link *channel.Endpoint, data []byte) {
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(data)})
	link.InjectInbound(ipv4.ProtocolNumber, p)
	p.DecRef()
}

func (g *Guest) addLink(ctx context.Context, addr netip.Prefix, mtu uint32, send func([]byte)) (*channel.Endpoint, error) {
	index := len(g.links)
	id := tcpip.NICID(index + 2)
	mac := guestMAC
	mac[4] += byte(index >> 8)
	mac[5] += byte(index)
	link := channel.New(GuestTXQueueLen, mtu, tcpip.LinkAddress(mac[:]))
	g.links = append(g.links, link)
	if e := g.CreateNICWithOptions(id, link, stack.NICOptions{Name: fmt.Sprintf("eth%d", index)}); e != nil {
		return nil, errors.New(e.String())
	}
	a := tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4(addr.Addr().As4()), PrefixLen: addr.Bits()}
	if e := g.AddProtocolAddress(id, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: a}, stack.AddressProperties{}); e != nil {
		return nil, errors.New(e.String())
	}
	if a.PrefixLen < 32 {
		g.AddRoute(tcpip.Route{Destination: a.Subnet(), NIC: id})
	}
	g.wg.Go(func() {
		for {
			p := link.ReadContext(ctx)
			if p == nil {
				return
			}
			v := p.ToView()
			send(v.AsSlice())
			v.Release()
			p.DecRef()
		}
	})
	return link, nil
}

func (g *Guest) Close() {
	g.cancel()
	g.wg.Wait()
	if g.Gateway != nil {
		for _, t := range g.Gateway.cfg.ExtraTunnels {
			t.SetReceiver(nil)
		}
		g.Gateway.Close()
	}
	g.Stack.Close()
	for _, link := range g.links {
		link.Close()
	}
	g.Stack.Wait()
}
