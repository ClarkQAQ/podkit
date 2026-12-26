package linux

import (
	"bytes"
	"maps"
	"slices"

	"github.com/ClarkQAQ/podkit/network"

	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
)

const (
	nlmsgDone  = 3
	rtmNewLink = 16
	rtmGetLink = 18
	rtmNewAddr = 20
	rtmGetAddr = 22
)

func netlinkAddr(port uint32) []byte {
	b := make([]byte, 12)
	le.PutUint16(b, afNetlink)
	le.PutUint32(b[4:], port)
	return b
}

func (t *task) bindNetlink(s *socket, port uint32) int64 {
	if port == 0 {
		port = uint32(t.Group)
		if port == 0 {
			port = uint32(t.ID)
		}
		for t.netlink[port] != nil {
			port++
		}
	} else if t.netlink[port] != nil {
		return -98
	}
	t.netlink[port] = s
	s.local = netlinkAddr(port)
	s.release = func() { delete(t.netlink, port) }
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

func (t *task) getTxQueueLen(ptr uint64) int64 {
	var req [40]byte // struct ifreq
	if !t.Read(ptr, req[:]) {
		return -14
	}
	g, err := t.internet()
	if err != nil {
		return -100
	}
	name, _, _ := bytes.Cut(req[:16], []byte{0})
	for _, nic := range g.NICInfo() {
		if nic.Name == string(name) {
			le.PutUint32(req[16:], txQueueLen(nic.Flags.Loopback))
			return t.copyout(ptr, req[:])
		}
	}
	return -19 // ENODEV
}

// NETLINK_ROUTE interface dumps for getifaddrs. Both rtgenmsg and the
// full ifinfomsg/ifaddrmsg start with a one-byte address family.
func (t *task) sendNetlink(s *socket, req, dest []byte) int64 {
	if len(req) < 17 || le.Uint32(req) < 17 || int(le.Uint32(req)) > len(req) {
		return -22
	}
	kind := le.Uint16(req[4:])
	if kind != rtmGetLink && kind != rtmGetAddr || le.Uint16(req[6:])&0x301 != 0x301 {
		return -95
	}
	if err := t.connectNetlink(s, dest); err != 0 {
		return err
	}
	g, err := t.internet()
	if err != nil {
		return -100
	}
	reply := func(kind uint16, b []byte) {
		le.PutUint32(b, uint32(len(b)))
		le.PutUint16(b[4:], kind)
		le.PutUint16(b[6:], 2) // NLM_F_MULTI
		copy(b[8:12], req[8:12])
		copy(b[12:16], s.local[4:8])
		s.messages = append(s.messages, message{data: b, from: netlinkAddr(0)})
	}
	nics := g.NICInfo()
	for _, id := range slices.Sorted(maps.Keys(nics)) {
		nic := nics[id]
		name := append([]byte(nic.Name), 0)
		if kind == rtmGetLink {
			b := make([]byte, 32)
			var flags uint32
			var mac [6]byte
			if nic.Flags.Loopback {
				le.PutUint16(b[18:], 772) // ARPHRD_LOOPBACK
				flags |= 8
			} else {
				le.PutUint16(b[18:], 1) // ARPHRD_ETHER
				flags |= 2 | 0x1000     // IFF_BROADCAST | IFF_MULTICAST
				mac = g.Gateway.MAC()
			}
			if nic.Flags.Up {
				flags |= 1
			}
			if nic.Flags.Running {
				flags |= 0x40 | 0x10000 // IFF_RUNNING | IFF_LOWER_UP
			}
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
