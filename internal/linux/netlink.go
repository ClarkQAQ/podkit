package linux

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"maps"
	"slices"

	"github.com/ClarkQAQ/podkit/network"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const (
	nlmsgDone        = 3
	netlinkSockDiag  = 4
	sockDiagByFamily = 20
	rtmNewLink       = 16
	rtmGetLink       = 18
	rtmNewAddr       = 20
	rtmGetAddr       = 22
	rtmNewRoute      = 24
	rtmGetRoute      = 26
)

type netlinkPort struct {
	protocol int
	id       uint32
}

func netlinkAddr(port uint32) []byte {
	b := make([]byte, 12)
	le.PutUint16(b, afNetlink)
	le.PutUint32(b[4:], port)
	return b
}

func (t *task) bindNetlink(s *socket, port uint32) int64 {
	key := netlinkPort{s.protocol, port}
	if port == 0 {
		key.id = uint32(t.Group)
		if key.id == 0 {
			key.id = uint32(t.ID)
		}
		for t.netlink[key] != nil {
			key.id++
		}
	} else if t.netlink[key] != nil {
		return -98
	}
	t.netlink[key] = s
	s.local = netlinkAddr(key.id)
	s.release = func() { delete(t.netlink, key) }
	return 0
}

func (t *task) connectNetlink(s *socket, dest []byte) int64 {
	if dest != nil && (len(dest) != 12 || le.Uint64(dest[4:]) != 0) {
		return -111
	}
	if s.local == nil {
		return t.bindNetlink(s, 0)
	}
	return 0
}

func netlinkAttr(b []byte, kind uint16, value []byte) []byte {
	b = le.AppendUint16(b, uint16(4+len(value)))
	b = le.AppendUint16(b, kind)
	b = append(b, value...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func txQueueLen(loopback bool) uint32 {
	if loopback {
		return 0
	}
	return network.GuestTXQueueLen
}

func linkDetails(g *network.Guest, nic stack.NICInfo) (kind uint16, flags uint32, mac [6]byte) {
	if nic.Flags.Loopback {
		kind, flags = 772, 8 // ARPHRD_LOOPBACK
	} else {
		kind, flags = 1, 2|0x1000 // IFF_BROADCAST | IFF_MULTICAST
		mac = g.Gateway.MAC()
	}
	if nic.Flags.Up {
		flags |= 1
	}
	if nic.Flags.Running {
		flags |= 0x40 | 0x10000 // IFF_RUNNING | IFF_LOWER_UP
	}
	return
}

func (t *task) interfaceIoctl(op, ptr uint64) int64 {
	switch op {
	case 0x8910, 0x8912, 0x8913, 0x8915, 0x8917, 0x8919, 0x891b, 0x891d, 0x8921, 0x8927, 0x8933, 0x8942, 0x8970:
	default:
		return -25
	}
	g, err := t.internet()
	if err != nil {
		return -100
	}
	nics := g.NICInfo()
	if op == 0x8912 { // SIOCGIFCONF
		return t.interfaceList(ptr, nics)
	}
	var req [40]byte // struct ifreq on arm64
	if !t.Read(ptr, req[:]) {
		return -14
	}
	name, _, _ := bytes.Cut(req[:16], []byte{0})
	for id, nic := range nics {
		if op == 0x8910 { // SIOCGIFNAME
			if uint32(id) != le.Uint32(req[16:]) {
				continue
			}
			clear(req[:16])
			copy(req[:16], nic.Name)
			return t.copyout(ptr, req[:])
		}
		if nic.Name != string(name) {
			continue
		}
		kind, flags, mac := linkDetails(g, nic)
		out := req[16:]
		clear(out)
		switch op {
		case 0x8913: // SIOCGIFFLAGS
			le.PutUint16(out, uint16(flags))
		case 0x8915, 0x8917, 0x8919, 0x891b: // address, peer, broadcast, netmask
			addr, err := g.GetMainNICAddress(id, ipv4.ProtocolNumber)
			if err != nil || addr.Address.Len() != 4 {
				return -99
			}
			le.PutUint16(out, afInet)
			subnet := addr.Subnet()
			switch op {
			case 0x891b:
				mask := subnet.Mask()
				copy(out[4:], mask.AsSlice())
			case 0x8919:
				if !nic.Flags.Loopback && addr.PrefixLen < 31 {
					ip := subnet.Broadcast()
					copy(out[4:], ip.AsSlice())
				}
			default:
				copy(out[4:], addr.Address.AsSlice())
			}
		case 0x891d, 0x8970: // metric and hardware map are zero for these virtual devices.
		case 0x8921: // SIOCGIFMTU
			le.PutUint32(out, nic.MTU)
		case 0x8927: // SIOCGIFHWADDR
			le.PutUint16(out, kind)
			copy(out[2:], mac[:])
		case 0x8933: // SIOCGIFINDEX
			le.PutUint32(out, uint32(id))
		case 0x8942: // SIOCGIFTXQLEN
			le.PutUint32(out, txQueueLen(nic.Flags.Loopback))
		}
		return t.copyout(ptr, req[:])
	}
	return -19 // ENODEV
}

func (t *task) interfaceList(ptr uint64, nics map[tcpip.NICID]stack.NICInfo) int64 {
	var conf [16]byte
	if !t.Read(ptr, conf[:]) {
		return -14
	}
	limit, addr := int32(le.Uint32(conf[:])), le.Uint64(conf[8:])
	var used int32
	for _, id := range slices.Sorted(maps.Keys(nics)) {
		nic := nics[id]
		for _, p := range nic.ProtocolAddresses {
			if p.Protocol != ipv4.ProtocolNumber {
				continue
			}
			var entry [40]byte
			if addr != 0 {
				if limit-used < int32(len(entry)) {
					break
				}
				copy(entry[:16], nic.Name)
				le.PutUint16(entry[16:], afInet)
				copy(entry[20:], p.AddressWithPrefix.Address.AsSlice())
				if !t.Write(addr+uint64(used), entry[:]) {
					return -14
				}
			}
			used += int32(len(entry))
		}
	}
	if !t.Put32(ptr, uint32(used)) {
		return -14
	}
	return 0
}

func (t *task) sendNetlink(s *socket, req, dest []byte) int64 {
	if len(req) < 17 || le.Uint32(req) < 17 || int(le.Uint32(req)) > len(req) {
		return -22
	}
	kind := le.Uint16(req[4:])
	flags := le.Uint16(req[6:])
	dump := flags&0x300 == 0x300
	if flags&1 == 0 {
		return -95
	}
	if s.protocol == netlinkSockDiag {
		if !dump || kind != sockDiagByFamily {
			return -95
		}
	} else if kind != rtmGetRoute && (!dump || kind != rtmGetLink && kind != rtmGetAddr) {
		return -95
	}
	if err := t.connectNetlink(s, dest); err != 0 {
		return err
	}
	reply := func(kind uint16, b []byte) {
		le.PutUint32(b, uint32(len(b)))
		le.PutUint16(b[4:], kind)
		if dump {
			le.PutUint16(b[6:], 2) // NLM_F_MULTI
		}
		copy(b[8:12], req[8:12])
		copy(b[12:16], s.local[4:8])
		s.messages = append(s.messages, message{data: b, from: netlinkAddr(0)})
		t.signalSocket(s)
	}
	if s.protocol == netlinkSockDiag {
		return t.inetDiag(req, reply)
	}
	g, err := t.internet()
	if err != nil {
		return -100
	}
	nics := g.NICInfo()
	if kind == rtmGetRoute {
		return netlinkRoutes(g, nics, req, dump, reply)
	}
	for _, id := range slices.Sorted(maps.Keys(nics)) {
		nic := nics[id]
		name := append([]byte(nic.Name), 0)
		if kind == rtmGetLink {
			b := make([]byte, 32)
			kind, flags, mac := linkDetails(g, nic)
			le.PutUint16(b[18:], kind)
			le.PutUint32(b[20:], uint32(id))
			le.PutUint32(b[24:], flags)
			b = netlinkAttr(b, 1, mac[:])                                                // IFLA_ADDRESS
			b = netlinkAttr(b, 3, name)                                                  // IFLA_IFNAME
			b = netlinkAttr(b, 4, le.AppendUint32(nil, nic.MTU))                         // IFLA_MTU
			b = netlinkAttr(b, 13, le.AppendUint32(nil, txQueueLen(nic.Flags.Loopback))) // IFLA_TXQLEN
			reply(rtmNewLink, b)
			continue
		}
		for _, p := range nic.ProtocolAddresses {
			var family byte
			switch p.Protocol {
			case ipv4.ProtocolNumber:
				family = afInet
			case ipv6.ProtocolNumber:
				family = afInet6
			default:
				continue
			}
			if req[16] != 0 && req[16] != family {
				continue
			}
			a := p.AddressWithPrefix
			b := make([]byte, 24)
			b[16], b[17], b[18] = family, byte(a.PrefixLen), 0x80 // IFA_F_PERMANENT
			if nic.Flags.Loopback {
				b[19] = 254 // RT_SCOPE_HOST
			}
			le.PutUint32(b[20:], uint32(id))
			b = netlinkAttr(b, 1, a.Address.AsSlice()) // IFA_ADDRESS
			if family == afInet {
				b = netlinkAttr(b, 2, a.Address.AsSlice()) // IFA_LOCAL
				b = netlinkAttr(b, 3, name)                // IFA_LABEL
			}
			reply(rtmNewAddr, b)
		}
	}
	reply(nlmsgDone, make([]byte, 20))
	return int64(len(req))
}

func (t *task) inetDiag(req []byte, reply func(uint16, []byte)) int64 {
	// nlmsghdr followed by inet_diag_req_v2.
	if len(req) < 72 || int(le.Uint32(req)) != len(req) {
		return -22
	}
	family, protocol := int(req[16]), int(req[17])
	if family != afInet && family != afInet6 || protocol != int(tcp.ProtocolNumber) && protocol != int(udp.ProtocolNumber) {
		return -95
	}
	states := le.Uint32(req[20:])
	sport, dport := binary.BigEndian.Uint16(req[24:]), binary.BigEndian.Uint16(req[26:])
	if [36]byte(req[28:64]) != [36]byte{} {
		return -95
	}
	// ss emits a single INET_DIAG_BC_S_COND with an unspecified address
	// for "sport = N". Reject other programs before emitting any rows so
	// callers can fall back to /proc/net without an unfiltered result.
	// Only family and prefixlen precede the padding at attr[10:12].
	if attr := req[72:]; len(attr) != 0 {
		if len(attr) != 20 || le.Uint16(attr) != 20 || le.Uint16(attr[2:]) != 1 ||
			attr[4] != 7 || attr[5] != 16 || le.Uint16(attr[6:]) != 20 ||
			le.Uint16(attr[8:]) != 0 || le.Uint32(attr[16:]) != 0 || sport != 0 {
			return -95
		}
		port := le.Uint32(attr[12:])
		if port == 0 || port > 65535 {
			return -95
		}
		sport = uint16(port)
	}
	for _, f := range t.socketFiles(family, protocol) {
		s := f.sock
		local, peer, state, tx, rx := s.inetInfo()
		if local.Port == 0 || states&(1<<state) == 0 ||
			sport != 0 && local.Port != sport || dport != 0 && peer.Port != dport {
			continue
		}
		if state == tcp.StateListen {
			tx = s.backlog
		}
		b := make([]byte, 16+72) // inet_diag_msg
		b[16], b[17] = byte(family), byte(state)
		binary.BigEndian.PutUint16(b[20:], local.Port)
		binary.BigEndian.PutUint16(b[22:], peer.Port)
		src, dst := inetIP(local, family), inetIP(peer, family)
		copy(b[24:40], src[:])
		copy(b[40:56], dst[:])
		le.PutUint64(b[60:], s.inode)
		le.PutUint32(b[72:], uint32(rx))
		le.PutUint32(b[76:], uint32(tx))
		le.PutUint32(b[80:], s.uid)
		le.PutUint32(b[84:], uint32(s.inode))
		reply(sockDiagByFamily, b)
	}
	reply(nlmsgDone, make([]byte, 20))
	return int64(len(req))
}

// Route dumps and destination lookups share the guest stack's actual routes.
func netlinkRoutes(g *network.Guest, nics map[tcpip.NICID]stack.NICInfo, req []byte, dump bool, reply func(uint16, []byte)) int64 {
	var target tcpip.Address
	if !dump {
		length := int(le.Uint32(req))
		if length < 28 {
			return -22
		}
		for attrs := req[28:length]; len(attrs) >= 4; {
			n := int(le.Uint16(attrs))
			if n < 4 || n > len(attrs) {
				return -22
			}
			if le.Uint16(attrs[2:]) == 1 { // RTA_DST
				if n != 8 && n != 20 {
					return -22
				}
				target = tcpip.AddrFromSlice(attrs[4:n])
			}
			attrs = attrs[min((n+3)&^3, len(attrs)):]
		}
		if target.Len() == 0 {
			return -22
		}
	}
	for _, r := range g.GetRouteTable() {
		dst := r.Destination.ID()
		prefix := r.Destination.Prefix()
		family, proto := byte(afInet), ipv4.ProtocolNumber
		if dst.Len() == 16 {
			family, proto = afInet6, ipv6.ProtocolNumber
		}
		if req[16] != 0 && req[16] != family {
			continue
		}
		if !dump {
			if !r.Destination.Contains(target) {
				continue
			}
			dst, prefix = target, target.Len()*8
		}
		b := make([]byte, 28)
		b[16], b[17] = family, byte(prefix)
		b[20], b[21], b[22], b[23] = 254, 2, 253, 1 // main table, kernel, link, unicast
		if nics[r.NIC].Flags.Loopback {
			b[20], b[22], b[23] = 255, 254, 2 // local table, host, local
		}
		if prefix != 0 {
			b = netlinkAttr(b, 1, dst.AsSlice())
		}
		b = netlinkAttr(b, 4, le.AppendUint32(nil, uint32(r.NIC)))
		if r.Gateway.Len() != 0 {
			b[22] = 0
			b = netlinkAttr(b, 5, r.Gateway.AsSlice())
		}
		if src, err := g.GetMainNICAddress(r.NIC, proto); err == nil {
			b = netlinkAttr(b, 7, src.Address.AsSlice())
		}
		reply(rtmNewRoute, b)
		if !dump {
			return int64(len(req))
		}
	}
	if !dump {
		return -101
	}
	reply(nlmsgDone, make([]byte, 20))
	return int64(len(req))
}

func (t *task) procRoutes() []byte {
	data := []byte("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n")
	g, err := t.internet()
	if err != nil {
		return data
	}
	nics := g.NICInfo()
	for _, r := range g.GetRouteTable() {
		dst := r.Destination.ID()
		nic := nics[r.NIC]
		if dst.Len() != 4 || nic.Flags.Loopback {
			continue
		}
		gateway, flags := uint32(0), 1
		if r.Gateway.Len() == 4 {
			gateway = le.Uint32(r.Gateway.AsSlice())
			flags |= 2
		}
		mask := r.Destination.Mask()
		data = fmt.Appendf(data, "%s\t%08X\t%08X\t%04X\t0\t0\t0\t%08X\t%d\t0\t0\n", nic.Name, le.Uint32(dst.AsSlice()), gateway, flags, le.Uint32(mask.AsSlice()), r.MTU)
	}
	return data
}
