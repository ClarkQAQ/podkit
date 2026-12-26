package local

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Each datagram carries the destination and source lease IDs followed by
// one IPv4 packet. Reusing a UDP port must not reconnect an expired lease.
const tokenSize = 32

var loopback = netip.MustParseAddr("127.0.0.1")

func (t *Endpoint) Address() netip.Addr { return t.self.Address }

// Claim the entire local pool so traffic for other networks cannot fall
// through to the host's default route.
func (t *Endpoint) Routes() []netip.Prefix { return []netip.Prefix{pool} }

func (t *Endpoint) SetReceiver(f func([]byte)) {
	t.mu.Lock()
	t.receive = f
	t.mu.Unlock()
}

// Called under mu. DNS always refreshes the table. Established flows reuse
// it until expiry or a packet from a new lease arrives.
func (t *Endpoint) refresh() ([]Member, error) {
	var live []Member
	err := withLock(filepath.Dir(t.dir), func() error {
		var err error
		live, err = members(t.dir)
		return err
	})
	t.peers = make(map[netip.Addr]Member, len(live))
	for _, m := range live {
		t.peers[m.Address] = m
	}
	t.expires = time.Now().Add(500 * time.Millisecond)
	return live, err
}

func (t *Endpoint) LookupIPv4(ctx context.Context, name string) ([]netip.Addr, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, true, err
	}
	query := strings.ToLower(strings.TrimSuffix(name, "."))
	short := strings.TrimSuffix(query, t.suffix)
	t.mu.Lock()
	members, err := t.refresh()
	t.mu.Unlock()
	if err != nil {
		return nil, true, err
	}
	matches := func(s string) bool { return strings.EqualFold(s, short) || strings.EqualFold(s, query) }
	for _, m := range members {
		if matches(m.Name) || slices.ContainsFunc(m.Aliases, matches) {
			return []netip.Addr{m.Address}, true, nil
		}
	}
	return nil, short != query || !strings.Contains(query, "."), nil
}

func (t *Endpoint) SendIPv4(packet []byte) {
	if len(packet) < 20 {
		return
	}
	dst := netip.AddrFrom4([4]byte(packet[16:20]))
	if !t.subnet.Contains(dst) {
		return
	}
	t.mu.Lock()
	peer, ok := t.peers[dst]
	if !ok || time.Now().After(t.expires) {
		t.refresh()
		peer = t.peers[dst]
		t.peers[dst] = peer // Also cache missed destinations until expiry.
	}
	t.mu.Unlock()
	if peer.port == 0 {
		return
	}
	data := make([]byte, 2*tokenSize+len(packet))
	copy(data, peer.token)
	copy(data[tokenSize:], t.self.token)
	copy(data[2*tokenSize:], packet)
	t.conn.WriteToUDPAddrPort(data, netip.AddrPortFrom(loopback, peer.port))
}

func (t *Endpoint) readLoop() {
	defer close(t.done)
	buf := make([]byte, 65535)
	for {
		n, from, err := t.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue // A peer may have closed its UDP socket.
		}
		if n < 2*tokenSize+20 || from.Addr() != loopback || string(buf[:tokenSize]) != t.self.token {
			continue
		}
		token := string(buf[tokenSize : 2*tokenSize])
		packet := buf[2*tokenSize : n]
		src := netip.AddrFrom4([4]byte(packet[12:16]))
		if !t.subnet.Contains(src) || netip.AddrFrom4([4]byte(packet[16:20])) != t.self.Address {
			continue
		}
		t.mu.Lock()
		peer := t.peers[src]
		if peer.token != token || time.Now().After(t.expires) {
			t.refresh()
			peer = t.peers[src]
		}
		receive := t.receive
		t.mu.Unlock()
		if receive != nil && peer.token == token && peer.port == from.Port() {
			receive(packet)
		}
	}
}
