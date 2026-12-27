package local

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"github.com/ClarkQAQ/podkit/internal/filelock"
)

// Each datagram carries the destination and source lease IDs followed by
// one IPv4 packet. Reusing a UDP port must not reconnect an expired lease.
const tokenSize = 32

var loopback = netip.MustParseAddr("127.0.0.1")

func (t *Endpoint) Address() netip.Addr  { return t.self.Address }
func (t *Endpoint) Subnet() netip.Prefix { return t.subnet }

// Claim the entire local pool so traffic for other networks cannot fall
// through to the host's default route.
func (t *Endpoint) Routes() []netip.Prefix {
	if !pool.Contains(t.subnet.Addr()) || t.subnet.Bits() < pool.Bits() {
		return []netip.Prefix{pool, t.subnet}
	}
	return []netip.Prefix{pool}
}

// CheckHostRoute keeps explicitly assigned subnets outside the automatic
// pool isolated, even if another project created one after this guest joined.
// Only new outbound host connections need to check the current subnet list.
func (t *Endpoint) CheckHostRoute(dst netip.Addr) error {
	return withNetworks(filepath.Dir(t.dir), false, func(nets []Info) error {
		for _, n := range nets {
			if n.Subnet.Contains(dst) {
				return fmt.Errorf("%s belongs to local network %q", dst, n.Name)
			}
		}
		return nil
	})
}

func (t *Endpoint) SetReceiver(f func([]byte)) {
	t.mu.Lock()
	t.receive = f
	t.mu.Unlock()
}

// Called under mu. A lease's names and address are immutable for its lifetime.
func (t *Endpoint) refresh() error {
	var live []Member
	err := withLock(filepath.Dir(t.dir), func() error {
		var err error
		live, err = members(t.dir)
		return err
	})
	t.peers = make(map[netip.Addr]Member, len(live))
	t.names = make(map[string]netip.Addr, len(live))
	for _, m := range live {
		t.peers[m.Address] = m
		t.names[strings.ToLower(m.Name)] = m.Address
		for _, alias := range m.Aliases {
			t.names[strings.ToLower(alias)] = m.Address
		}
	}
	t.expires = time.Now().Add(500 * time.Millisecond)
	return err
}

// Check just the cached lease, including after an unclean exit. Shared
// probes never make an abandoned lease look owned to another reader.
func (t *Endpoint) live(token string) bool {
	f, err := filelock.OpenLease(filepath.Join(t.dir, token+".lease"))
	if err != nil {
		return false
	}
	defer f.Close()
	free, err := filelock.TrySharedLease(f)
	return err == nil && !free
}

func (t *Endpoint) LookupIPv4(ctx context.Context, name string) ([]netip.Addr, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, true, err
	}
	query := strings.ToLower(strings.TrimSuffix(name, "."))
	short := strings.TrimSuffix(query, t.suffix)
	lookup := func() Member {
		addr, ok := t.names[short]
		if !ok {
			addr = t.names[query]
		}
		return t.peers[addr]
	}
	t.mu.Lock()
	m := lookup()
	t.mu.Unlock()
	if m.token == "" || !t.live(m.token) {
		t.mu.Lock()
		err := t.refresh()
		m = lookup()
		t.mu.Unlock()
		if err != nil {
			return nil, true, err
		}
	}
	if m.token != "" {
		return []netip.Addr{m.Address}, true, nil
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
