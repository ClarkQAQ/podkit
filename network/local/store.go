package local

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/ClarkQAQ/podkit/internal/filelock"
	"github.com/ClarkQAQ/podkit/storage"
)

// DefaultName is the built-in network shared by containers in one home.
const DefaultName = "podkit"

var ErrNetworkNotFound = errors.New("not found")

var validName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]*(\.[a-zA-Z0-9][a-zA-Z0-9_-]*)*$`)

func networkDir(home storage.Home, name string) (string, error) {
	if !validName.MatchString(name) || !filepath.IsLocal(name) || name == "direct" || name == "off" {
		return "", fmt.Errorf("invalid local network name %q", name)
	}
	base, err := home.Managed()
	if err != nil {
		return "", err
	}
	return base.Path(filepath.Join("networks", name)), nil
}

// Serialize subnet allocation and membership changes across CLI processes.
// The lock is released before starting or stopping packet delivery.
func withLock(root string, fn func() error) error {
	f, err := os.OpenFile(filepath.Join(root, ".lock"), os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := filelock.Lock(f); err != nil {
		return err
	}
	return fn()
}

func readNetwork(dir string) (Info, error) {
	name := filepath.Base(dir)
	b, err := os.ReadFile(filepath.Join(dir, "subnet"))
	if err != nil {
		return Info{}, err
	}
	prefix, err := netip.ParsePrefix(strings.TrimSpace(string(b)))
	if err != nil || !validSubnet(prefix) {
		return Info{}, fmt.Errorf("invalid subnet for network %q", name)
	}
	return Info{Name: name, Subnet: prefix, Members: []Member{}}, nil
}

func validSubnet(subnet netip.Prefix) bool {
	if !subnet.Addr().Is4() || subnet != subnet.Masked() || subnet.Bits() > 30 {
		return false
	}
	// These destinations are handled inside the guest or virtual gateway.
	for _, reserved := range []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("10.0.2.0/24"),
		netip.MustParsePrefix("224.0.0.0/4"),
	} {
		if subnet.Overlaps(reserved) {
			return false
		}
	}
	return true
}

func newNetwork(name string, nets []Info, subnet netip.Prefix) (Info, error) {
	if subnet != (netip.Prefix{}) && !validSubnet(subnet) {
		return Info{}, fmt.Errorf("invalid subnet %s for network %q", subnet, name)
	}
	for _, n := range nets {
		if strings.EqualFold(n.Name, name) {
			return Info{}, fmt.Errorf("network %q already exists", name)
		}
		if subnet.Overlaps(n.Subnet) {
			return Info{}, fmt.Errorf("subnet %s overlaps network %q (%s)", subnet, n.Name, n.Subnet)
		}
	}
	if !subnet.IsValid() {
		ip := pool.Addr().As4()
		for i := range 256 {
			ip[2] = byte(i)
			candidate := netip.PrefixFrom(netip.AddrFrom4(ip), 24)
			if !slices.ContainsFunc(nets, func(n Info) bool { return n.Subnet.Overlaps(candidate) }) {
				subnet = candidate
				break
			}
		}
		if !subnet.IsValid() {
			return Info{}, errors.New("no free local subnets")
		}
	}
	return Info{Name: name, Subnet: subnet, Members: []Member{}}, nil
}

func saveNetwork(root string, info Info) error {
	tmp, err := os.MkdirTemp(root, ".create-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := os.WriteFile(filepath.Join(tmp, "subnet"), []byte(info.Subnet.String()+"\n"), 0600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(root, info.Name))
}

// Keep queries on an empty home read-only. The first create or default
// join persists the reserved subnet while holding the same lock as allocation.
func withNetworks(root string, persist bool, fn func([]Info) error) error {
	if persist {
		if err := os.MkdirAll(root, 0755); err != nil {
			return err
		}
	} else if _, err := os.Stat(root); errors.Is(err, os.ErrNotExist) {
		info, err := newNetwork(DefaultName, nil, netip.Prefix{})
		if err != nil {
			return err
		}
		return fn([]Info{info})
	}
	return withLock(root, func() error {
		entries, err := os.ReadDir(root)
		if err != nil {
			return err
		}
		var nets []Info
		hasDefault := false
		for _, entry := range entries {
			if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
				continue
			}
			info, err := readNetwork(filepath.Join(root, entry.Name()))
			if err != nil {
				return err
			}
			nets = append(nets, info)
			if strings.EqualFold(info.Name, DefaultName) {
				hasDefault = true
			}
		}
		// Existing homes may already use the first /24 for a custom network.
		if !hasDefault {
			info, err := newNetwork(DefaultName, nets, netip.Prefix{})
			if err != nil {
				return err
			}
			if persist {
				if err := saveNetwork(root, info); err != nil {
					return err
				}
			}
			nets = append(nets, info)
			slices.SortFunc(nets, func(a, b Info) int { return strings.Compare(a.Name, b.Name) })
		}
		return fn(nets)
	})
}

// Create reserves a /24 subnet in the selected home.
func Create(home storage.Home, name string) (Info, error) {
	return CreateSubnet(home, name, netip.Prefix{})
}

// CreateSubnet reserves an IPv4 subnet. A zero prefix selects a free /24.
func CreateSubnet(home storage.Home, name string, subnet netip.Prefix) (Info, error) {
	dir, err := networkDir(home, name)
	if err != nil {
		return Info{}, err
	}
	if strings.EqualFold(name, DefaultName) {
		return Info{}, fmt.Errorf("network %q already exists", name)
	}
	root := filepath.Dir(dir)
	var info Info
	err = withNetworks(root, true, func(nets []Info) error {
		var err error
		info, err = newNetwork(name, nets, subnet)
		if err != nil {
			return err
		}
		return saveNetwork(root, info)
	})
	return info, err
}

func (n *Info) loadMembers(root string) error {
	live, err := members(filepath.Join(root, n.Name))
	if errors.Is(err, os.ErrNotExist) && n.Name == DefaultName {
		return nil // The built-in network has not been used yet.
	}
	if err == nil {
		n.Members = live
	}
	return err
}

// List returns local networks and their running members.
func List(home storage.Home) ([]Info, error) {
	base, err := home.Managed()
	if err != nil {
		return nil, err
	}
	root := base.Path("networks")
	var result []Info
	err = withNetworks(root, false, func(nets []Info) error {
		for i := range nets {
			if err := nets[i].loadMembers(root); err != nil {
				return err
			}
		}
		result = nets
		return nil
	})
	return result, err
}

func onNetwork(dir string, join bool, fn func(Info) error) error {
	root, name := filepath.Dir(dir), filepath.Base(dir)
	visit := func(info Info) error {
		if err := info.loadMembers(root); err != nil {
			return err
		}
		return fn(info)
	}
	// Only a missing built-in network needs a scan for an available subnet.
	// Recheck under the allocation lock in case another process joined first.
	if strings.EqualFold(name, DefaultName) {
		if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
			return withNetworks(root, join, func(nets []Info) error {
				for _, n := range nets {
					if strings.EqualFold(n.Name, DefaultName) {
						return visit(n)
					}
				}
				return fmt.Errorf("network %q %w", name, ErrNetworkNotFound)
			})
		}
	}
	err := withLock(root, func() error {
		info, err := readNetwork(dir)
		if err != nil {
			return err
		}
		return visit(info)
	})
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("network %q %w", name, ErrNetworkNotFound)
	}
	return err
}

// Inspect returns one local network and its running members.
func Inspect(home storage.Home, name string) (Info, error) {
	dir, err := networkDir(home, name)
	if err != nil {
		return Info{}, err
	}
	var info Info
	err = onNetwork(dir, false, func(n Info) error {
		info = n
		return nil
	})
	return info, err
}

// Remove deletes an unused network.
func Remove(home storage.Home, name string) error {
	if strings.EqualFold(name, DefaultName) {
		return fmt.Errorf("cannot remove built-in network %q", DefaultName)
	}
	dir, err := networkDir(home, name)
	if err != nil {
		return err
	}
	return onNetwork(dir, false, func(info Info) error {
		if len(info.Members) != 0 {
			return fmt.Errorf("network %q is in use by %q", name, info.Members[0].Name)
		}
		return os.RemoveAll(dir)
	})
}

// CheckContainerAddress validates an address without changing a running
// container's lease. Joining repeats the check while creating the new lease.
func CheckContainerAddress(home storage.Home, name, container string, ip netip.Addr) error {
	dir, err := networkDir(home, name)
	if err != nil {
		return err
	}
	base := storage.Home(filepath.Dir(filepath.Dir(dir)))
	return filelock.WithStore(base.Path("oci"), os.O_RDONLY, func() error {
		return onNetwork(dir, false, func(info Info) error {
			taken, _, err := reservedAddresses(base, info, container)
			if err != nil {
				return err
			}
			info.Members = slices.DeleteFunc(info.Members, func(m Member) bool { return m.Name == container })
			_, err = allocate(info, Member{Name: container, Address: ip}, taken)
			return err
		})
	})
}

// Acquire the store lock before the network lock so a slow image open
// does not stall DNS and traffic on existing networks.
func (e *Endpoint) claim(dir, owner string, reserved []netip.Addr) error {
	base := storage.Home(filepath.Dir(filepath.Dir(dir)))
	assign := func(info Info) error {
		taken, saved, err := reservedAddresses(base, info, owner)
		if err != nil {
			return err
		}
		if !e.self.Address.IsValid() {
			e.self.Address = saved
			for _, addr := range reserved {
				taken[addr] = "reserved"
			}
		}
		addr, err := allocate(info, e.self, taken)
		if err != nil {
			return err
		}
		e.subnet = info.Subnet
		e.self.Address = addr
		e.dir = filepath.Join(filepath.Dir(dir), info.Name)
		e.lease, err = writeLease(e.dir, e.self)
		return err
	}
	return filelock.WithStore(base.Path("oci"), os.O_RDONLY, func() error {
		return onNetwork(dir, true, assign)
	})
}

// The container directory owns the reservation, so rename and removal
// need no separate network update. Only allocation scans launch settings.
func reservedAddresses(home storage.Home, info Info, owner string) (map[netip.Addr]string, netip.Addr, error) {
	taken := make(map[netip.Addr]string)
	var saved netip.Addr
	dir := home.Path("containers")
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return taken, saved, nil
	}
	if err != nil {
		return nil, saved, err
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		path := filepath.Join(dir, entry.Name(), "launch.json")
		b, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, saved, err
		}
		var cfg struct {
			Network  string       `json:"network"`
			IP       netip.Addr   `json:"ip_address"`
			Networks []Attachment `json:"networks"`
		}
		if err := json.Unmarshal(b, &cfg); err != nil {
			return nil, saved, fmt.Errorf("%s: %w", path, err)
		}
		if len(cfg.Networks) == 0 {
			cfg.Networks = []Attachment{{Name: cfg.Network, IPAddress: cfg.IP}}
		}
		for _, conn := range cfg.Networks {
			if !strings.EqualFold(conn.Name, info.Name) || !info.Subnet.Contains(conn.IPAddress) {
				continue
			}
			if sameContainer(dir, entry, owner) {
				saved = conn.IPAddress
			} else {
				taken[conn.IPAddress] = entry.Name()
			}
		}
	}
	return taken, saved, nil
}

func sameContainer(dir string, entry os.DirEntry, owner string) bool {
	if entry.Name() == owner {
		return true
	}
	if !strings.EqualFold(entry.Name(), owner) {
		return false
	}
	// Container names follow the host filesystem's case sensitivity.
	a, err := entry.Info()
	if err != nil {
		return false
	}
	b, err := os.Stat(filepath.Join(dir, owner))
	return err == nil && os.SameFile(a, b)
}

type record struct {
	Member
	UDPPort uint16 `json:"port"`
}

// A live endpoint keeps its lease locked. Process exit releases the lock
// even after a crash, so the next reader can reclaim its IP and names.
func readLease(path string) (Member, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return Member{}, err
	}
	free, err := filelock.TryLease(f)
	if err != nil || free {
		f.Close()
		if err != nil {
			return Member{}, err
		}
		return Member{}, os.Remove(path)
	}
	defer f.Close()
	var r record
	if err := json.NewDecoder(f).Decode(&r); err != nil {
		return Member{}, err
	}
	r.port = r.UDPPort
	r.token = strings.TrimSuffix(filepath.Base(path), ".lease")
	return r.Member, nil
}

func writeLease(dir string, m Member) (*os.File, error) {
	path := filepath.Join(dir, m.token+".lease")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if ok, lockErr := filelock.TryLease(f); lockErr != nil {
		err = lockErr
	} else if !ok {
		err = errors.New("new lease is already locked")
	} else {
		err = json.NewEncoder(f).Encode(record{Member: m, UDPPort: m.port})
	}
	if err != nil {
		f.Close()
		os.Remove(path)
		return nil, err
	}
	return f, nil
}
