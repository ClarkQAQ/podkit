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

func allocate(info Info, self Member) (netip.Addr, error) {
	names := make(map[string]bool)
	var taken [256]bool
	suffix := "." + strings.ToLower(info.Name)
	for _, m := range info.Members {
		taken[m.Address.As4()[3]] = true
		for _, s := range m.hostnames() {
			key := strings.ToLower(s)
			names[key], names[key+suffix] = true, true
		}
	}
	for _, s := range self.hostnames() {
		if !validName.MatchString(s) {
			return netip.Addr{}, fmt.Errorf("invalid local network hostname %q", s)
		}
		key := strings.ToLower(s)
		if names[key] || names[key+suffix] {
			return netip.Addr{}, fmt.Errorf("hostname %q is already in use on network %q", s, info.Name)
		}
		names[key], names[key+suffix] = true, true
	}
	for i := 2; i < 255; i++ {
		if !taken[i] {
			ip := info.Subnet.Addr().As4()
			ip[3] = byte(i)
			return netip.AddrFrom4(ip), nil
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
	expires time.Time

	done chan struct{}
	once sync.Once
	err  error
}

// Join allocates an address and DNS names until Close. An empty member
// name requests a temporary name for an anonymous guest.
func Join(home storage.Home, name, member string, aliases ...string) (*Endpoint, error) {
	dir, err := networkDir(home, name)
	if err != nil {
		return nil, err
	}
	if member == "" {
		member = strings.ToLower(rand.Text()[:12])
	}
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loopback, 0)))
	if err != nil {
		return nil, err
	}
	var id [tokenSize / 2]byte
	rand.Read(id[:])
	e := &Endpoint{
		conn: conn, suffix: "." + strings.ToLower(name), done: make(chan struct{}),
		self: Member{
			Name: member, Aliases: slices.Clone(aliases),
			port:  conn.LocalAddr().(*net.UDPAddr).AddrPort().Port(),
			token: hex.EncodeToString(id[:]),
		},
	}
	err = onNetwork(dir, true, func(info Info) error {
		addr, err := allocate(info, e.self)
		if err != nil {
			return err
		}
		e.subnet = info.Subnet
		e.self.Address = addr
		e.dir = filepath.Join(filepath.Dir(dir), info.Name)
		e.lease, err = writeLease(e.dir, e.self)
		return err
	})
	if err != nil {
		conn.Close()
		return nil, err
	}
	go e.readLoop()
	return e, nil
}

// Close stops delivery and releases the address and names.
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
