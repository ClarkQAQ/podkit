// Package local connects guests in separate processes on the same host.
package local

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ClarkQAQ/podkit/storage"
)

var pool = netip.MustParsePrefix("10.89.0.0/16")

// Attachment records one network on a container. IPAddress is the assigned
// address, which may have been allocated automatically instead of requested.
type Attachment struct {
	Name        string       `json:"name"`
	IPAddress   netip.Addr   `json:"ip_address,omitzero"`
	RequestedIP netip.Addr   `json:"requested_ip,omitzero"`
	Aliases     []string     `json:"aliases,omitempty"`
	Reserved    []netip.Addr `json:"reserved,omitempty"` // Static addresses of services starting later.
}

type Member struct {
	Name    string     `json:"name"`
	Address netip.Addr `json:"address"`
	Aliases []string   `json:"aliases,omitempty"`
	port    uint16
	token   string
}

func (m Member) hostnames() []string {
	return append([]string{m.Name}, m.Aliases...)
}

type Info struct {
	Name    string       `json:"name"`
	Subnet  netip.Prefix `json:"subnet"`
	Members []Member     `json:"members"`
}

// CheckAddress excludes the network, gateway and broadcast addresses.
func (info Info) CheckAddress(addr netip.Addr) error {
	if !addr.Is4() || !info.Subnet.Contains(addr) || addr.Compare(info.Subnet.Addr().Next()) <= 0 || !info.Subnet.Contains(addr.Next()) {
		return fmt.Errorf("IP %s is not a usable address on network %q (%s)", addr, info.Name, info.Subnet)
	}
	return nil
}

func members(dir string) ([]Member, error) {
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	result := []Member{}
	for _, file := range files {
		if !strings.HasSuffix(file.Name(), ".lease") {
			continue
		}
		m, err := readLease(filepath.Join(dir, file.Name()))
		if err != nil {
			return nil, err
		}
		if m.token != "" {
			result = append(result, m)
		}
	}
	slices.SortFunc(result, func(a, b Member) int { return strings.Compare(a.Name, b.Name) })
	return result, nil
}

func allocate(info Info, self Member, taken map[netip.Addr]string) (netip.Addr, error) {
	names := make(map[string]bool)
	suffix := "." + strings.ToLower(info.Name)
	for _, m := range info.Members {
		taken[m.Address] = m.Name
		for _, s := range m.hostnames() {
			key := strings.ToLower(s)
			names[key], names[key+suffix] = true, true
		}
	}
	// A member may own both a short name and its network-qualified form.
	declared := make(map[string]bool)
	for _, s := range self.hostnames() {
		if !validName.MatchString(s) {
			return netip.Addr{}, fmt.Errorf("invalid local network hostname %q", s)
		}
		key := strings.ToLower(s)
		if declared[key] || names[key] || names[key+suffix] {
			return netip.Addr{}, fmt.Errorf("hostname %q is already in use on network %q", s, info.Name)
		}
		declared[key] = true
	}
	if addr := self.Address; addr.IsValid() {
		if err := info.CheckAddress(addr); err != nil {
			return netip.Addr{}, err
		}
		if owner, busy := taken[addr]; busy {
			return netip.Addr{}, fmt.Errorf("IP %s is already assigned to %q on network %q", addr, owner, info.Name)
		}
		return addr, nil
	}
	for addr := info.Subnet.Addr().Next().Next(); info.Subnet.Contains(addr.Next()); addr = addr.Next() {
		if _, busy := taken[addr]; !busy {
			return addr, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("no free addresses on network %q", info.Name)
}

// Endpoint implements network.Tunnel for one guest.
type Endpoint struct {
	dir    string
	lease  *os.File
	conn   *net.UDPConn
	self   Member
	suffix string
	subnet netip.Prefix

	mu      sync.Mutex
	receive func([]byte)
	peers   map[netip.Addr]Member
	names   map[string]netip.Addr
	expires time.Time

	done chan struct{}
	once sync.Once
	err  error
}

// Join allocates an address and DNS names until Close. An empty member
// name requests a temporary name for an anonymous guest.
func Join(home storage.Home, name, member string, aliases ...string) (*Endpoint, error) {
	return join(home, name, Member{Name: member, Aliases: aliases}, "", nil)
}

// JoinContainer uses the container's saved address on this network unless
// ip is specified. The caller saves Address in launch.json after startup.
// An empty container name gets a temporary lease.
func JoinContainer(home storage.Home, name, container string, ip netip.Addr, aliases ...string) (*Endpoint, error) {
	return Attachment{Name: name, IPAddress: ip, Aliases: aliases}.Join(home, container)
}

// Join claims the container's lease and skips pending static addresses
// during automatic allocation.
func (a Attachment) Join(home storage.Home, container string) (*Endpoint, error) {
	return join(home, a.Name, Member{Name: container, Address: a.IPAddress, Aliases: a.Aliases}, container, a.Reserved)
}

func join(home storage.Home, name string, member Member, owner string, reserved []netip.Addr) (*Endpoint, error) {
	dir, err := networkDir(home, name)
	if err != nil {
		return nil, err
	}
	if member.Name == "" {
		member.Name = strings.ToLower(rand.Text()[:12])
	}
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loopback, 0)))
	if err != nil {
		return nil, err
	}
	var id [tokenSize / 2]byte
	rand.Read(id[:])
	member.Aliases = slices.Clone(member.Aliases)
	member.port = conn.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	member.token = hex.EncodeToString(id[:])
	e := &Endpoint{
		conn: conn, suffix: "." + strings.ToLower(name), done: make(chan struct{}),
		self: member,
	}
	err = e.claim(dir, owner, reserved)
	if err != nil {
		conn.Close()
		return nil, err
	}
	go e.readLoop()
	return e, nil
}

// Close stops delivery and releases the live lease. Saved container addresses remain reserved.
func (e *Endpoint) Close() error {
	e.once.Do(func() {
		e.err = e.conn.Close()
		<-e.done
		err := withLock(filepath.Dir(e.dir), func() error {
			return errors.Join(e.lease.Close(), os.Remove(e.lease.Name()))
		})
		if err != nil {
			// Release the lease even if the store is no longer accessible.
			e.lease.Close()
			e.err = errors.Join(e.err, err)
		}
	})
	return e.err
}
