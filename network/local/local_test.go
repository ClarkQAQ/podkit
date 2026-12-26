package local

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ClarkQAQ/podkit/storage"
)

func TestExplicitSubnet(t *testing.T) {
	home := storage.Home(t.TempDir())
	if _, err := Inspect(home, "missing"); !errors.Is(err, ErrNetworkNotFound) {
		t.Fatal(err)
	}
	peer, err := Join(home, DefaultName, "outside")
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	for _, subnet := range []string{"::/64", "10.0.2.0/23", "172.17.0.7/24", "172.17.0.0/31", "10.89.0.0/23"} {
		if _, err := CreateSubnet(home, "bad", netip.MustParsePrefix(subnet)); err == nil {
			t.Errorf("accepted %s", subnet)
		}
	}
	prefix := netip.MustParsePrefix("172.22.2.0/23")
	if _, err := CreateSubnet(home, "large", prefix); err != nil {
		t.Fatal(err)
	}
	if info, err := Inspect(home, "large"); err != nil || info.Subnet != prefix {
		t.Fatalf("subnet not preserved: %v, %v", info, err)
	}
	for _, subnet := range []string{"172.22.3.64/26", "172.22.0.0/20"} {
		if _, err := CreateSubnet(home, "overlap", netip.MustParsePrefix(subnet)); err == nil {
			t.Errorf("accepted overlapping %s", subnet)
		}
	}
	for _, ip := range []string{"172.22.2.255", "172.22.3.0", "172.22.3.1"} {
		a := netip.MustParseAddr(ip)
		if peer.CheckHostRoute(a) == nil {
			t.Fatalf("peer can reach %v through the host", a)
		}
		e, err := JoinContainer(home, "large", "dev", a)
		if err != nil {
			t.Fatal(err)
		}
		if err := CheckContainerAddress(home, "large", "dev", a); err != nil {
			t.Errorf("self collision: %v", err)
		}
		if err := CheckContainerAddress(home, "large", "other", a); err == nil {
			t.Error("live IP was free")
		}
		e.Close()
	}
	if err := peer.CheckHostRoute(netip.MustParseAddr("192.0.2.1")); err != nil {
		t.Fatalf("unrelated host route: %v", err)
	}
	if _, err := CreateSubnet(home, "tiny", netip.MustParsePrefix("10.89.1.64/30")); err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"10.89.1.64", "10.89.1.65", "10.89.1.67", "10.89.1.68"} {
		if err := CheckContainerAddress(home, "tiny", "dev", netip.MustParseAddr(ip)); err == nil {
			t.Errorf("accepted %s", ip)
		}
	}
	e, err := Join(home, "tiny", "one")
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if e.Address().String() != "10.89.1.66" {
		t.Fatal(e.Address())
	}
	if extra, err := Join(home, "tiny", "two"); err == nil {
		extra.Close()
		t.Fatal("allocated an address on a full subnet")
	}
	if n, err := Create(home, "other"); err != nil || n.Subnet.String() != "10.89.2.0/24" {
		t.Fatalf("automatic allocation: %v, %v", n, err)
	}
}

func TestNetworkLifecycle(t *testing.T) {
	home := storage.Home(t.TempDir())
	if nets, err := List(home); err != nil || len(nets) != 1 || nets[0].Name != DefaultName || len(nets[0].Members) != 0 {
		t.Fatalf("empty store: %v, %v", nets, err)
	}
	builtin, err := Inspect(home, DefaultName)
	if err != nil || builtin.Subnet.String() != "10.89.0.0/24" {
		t.Fatalf("default network: %v, %v", builtin, err)
	}
	if _, err := os.Stat(home.Path("networks")); !os.IsNotExist(err) {
		t.Fatalf("query created a network store: %v", err)
	}
	if err := Remove(home, DefaultName); err == nil {
		t.Fatal("removed built-in network")
	}
	for _, name := range []string{"", ".", "..", "../invalid", "a/b", "off", "direct", DefaultName, "PODKIT"} {
		if _, err := Create(home, name); err == nil {
			t.Errorf("created network %q", name)
		}
	}
	first, err := Create(home, "one")
	if err != nil {
		t.Fatal(err)
	}
	if first.Subnet.Overlaps(builtin.Subnet) {
		t.Fatal("custom network overlaps the default")
	}
	if _, err := Create(home, "one"); err == nil {
		t.Fatal("duplicate creation")
	}
	second, err := Create(home, "two")
	if err != nil || first.Subnet.Overlaps(second.Subnet) {
		t.Fatalf("subnets: %v %v, %v", first, second, err)
	}
	if _, err := Join(home, "missing", "db"); err == nil {
		t.Fatal("joined nonexistent network")
	}
	db, err := Join(home, "one", "db", "cache")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, names := range [][]string{{"DB"}, {"cache"}, {"db.one"}, {"web", "cache.one"}, {"web", "db"}, {"web", "CACHE"}, {"web", "x", "X"}, {"web", ""}} {
		if e, err := Join(home, "one", names[0], names[1:]...); err == nil {
			e.Close()
			t.Errorf("unexpected hostname acceptance: %v", names)
		}
	}
	other, err := Join(home, "two", "db", "cache")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if ips, ok, err := other.LookupIPv4(t.Context(), "cache"); err != nil || !ok || len(ips) != 1 || ips[0] != other.Address() {
		t.Fatalf("alias resolution: %v %v %v", ips, ok, err)
	}
	if _, ok, err := db.LookupIPv4(t.Context(), "example.org"); err != nil || ok {
		t.Fatalf("expected external DNS fallback: %v %v", ok, err)
	}
	if err := Remove(home, "one"); err == nil {
		t.Fatal("removed active network")
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := Remove(home, "one"); err != nil {
		t.Fatal(err)
	}
	reused, err := Create(home, "three")
	if err != nil || reused.Subnet != first.Subnet {
		t.Fatalf("subnet reuse: %v, %v", reused, err)
	}
}

func TestQualifiedHostnameOnSameMember(t *testing.T) {
	home := storage.Home(t.TempDir())
	peer, err := Join(home, DefaultName, "web.podkit", "WEB")
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if other, err := Join(home, DefaultName, "client", "web"); err == nil {
		other.Close()
		t.Fatal("another member claimed the same hostname")
	}
}

func TestConcurrentJoin(t *testing.T) {
	home := storage.Home(t.TempDir())
	info, err := Inspect(home, DefaultName)
	if err != nil {
		t.Fatal(err)
	}
	const count = 12
	var wg sync.WaitGroup
	var peers [count]*Endpoint
	for i := range peers {
		wg.Go(func() {
			e, err := Join(home, DefaultName, "", fmt.Sprintf("peer-%d", i))
			if err != nil {
				t.Error(err)
				return
			}
			peers[i] = e
			t.Cleanup(func() { e.Close() })
		})
	}
	wg.Wait()
	n, err := Inspect(home, DefaultName)
	if err != nil || len(n.Members) != count {
		t.Fatalf("expected %d members, got %d: %v", count, len(n.Members), err)
	}
	seen := map[netip.Addr]bool{}
	for _, m := range n.Members {
		if m.Name == "" || seen[m.Address] || !info.Subnet.Contains(m.Address) {
			t.Fatalf("invalid member: %v", m)
		}
		seen[m.Address] = true
	}
	for _, e := range peers {
		wg.Go(func() {
			if err := e.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n, err := Inspect(home, DefaultName); err != nil || n.Subnet != info.Subnet || len(n.Members) != 0 {
		t.Fatalf("idle default network: %v, %v", n, err)
	}
}

func TestRequestedAddress(t *testing.T) {
	home := storage.Home(t.TempDir())
	join := func(ip string) (*Endpoint, error) {
		return JoinContainer(home, DefaultName, "", netip.MustParseAddr(ip))
	}
	for _, ip := range []string{"::1", "::ffff:10.89.0.2", "10.89.1.2", "10.89.0.0", "10.89.0.1", "10.89.0.255"} {
		if e, err := join(ip); err == nil {
			e.Close()
			t.Errorf("accepted %s", ip)
		}
	}
	for _, ip := range []string{"10.89.0.2", "10.89.0.254"} {
		e, err := join(ip)
		if err != nil {
			t.Fatal(err)
		}
		if e.Address().String() != ip {
			t.Errorf("requested %s, got %s", ip, e.Address())
		}
		if other, err := join(ip); err == nil {
			other.Close()
			t.Errorf("claimed active IP %s twice", ip)
		}
		e.Close()
	}
}

func TestStoppedContainerAddress(t *testing.T) {
	home := storage.Home(t.TempDir())
	dir := home.Path("containers/dev")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	const ip = "10.89.0.2"
	if err := os.WriteFile(filepath.Join(dir, "launch.json"), []byte(`{"network":"podkit","ip_address":"10.89.0.2"}`), 0600); err != nil {
		t.Fatal(err)
	}
	// An SDK endpoint's DNS name is not a container identity.
	peer, err := Join(home, DefaultName, "dev")
	if err != nil {
		t.Fatal(err)
	}
	if err := peer.Close(); err != nil {
		t.Fatal(err)
	}
	if peer.Address().String() == ip {
		t.Fatal("SDK reused a container's reserved address")
	}
	if e, err := JoinContainer(home, DefaultName, "other", netip.MustParseAddr(ip)); err == nil {
		e.Close()
		t.Fatal("claimed a stopped container's IP")
	} else if !strings.Contains(err.Error(), ip) || !strings.Contains(err.Error(), "dev") {
		t.Fatalf("expected address and owner in conflict error: %v", err)
	}
	alternate, err := JoinContainer(home, DefaultName, "DEV", netip.Addr{})
	if err != nil {
		t.Fatal(err)
	}
	defer alternate.Close()
	_, err = os.Stat(home.Path("containers/DEV"))
	if (alternate.Address().String() == ip) != (err == nil) {
		t.Fatalf("case variant DEV received %s, directory lookup: %v", alternate.Address(), err)
	}
}

func TestAbandonedLease(t *testing.T) {
	if dir := os.Getenv("PODKIT_TEST_NETWORK_CHILD"); dir != "" {
		e, err := Join(storage.Home(dir), "app", "web", "api")
		if err != nil {
			t.Fatal(err)
		}
		// Simulate the worker exiting without running any cleanup.
		fmt.Print(e.Address())
		os.Exit(0)
	}
	home := storage.Home(t.TempDir())
	if _, err := Create(home, "app"); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestAbandonedLease$")
	cmd.Env = append(os.Environ(), "PODKIT_TEST_NETWORK_CHILD="+string(home))
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("child: %s, %v", out, err)
	}
	files, err := filepath.Glob(home.Path("networks/app/*.lease"))
	if err != nil || len(files) != 1 {
		t.Fatalf("missing abandoned lease: %v, %v", files, err)
	}
	e, err := Join(home, "app", "web", "api")
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if e.Address().String() != string(out) {
		t.Errorf("expected address %s, got %s", out, e.Address())
	}
	if _, err := os.Stat(files[0]); !os.IsNotExist(err) {
		t.Errorf("abandoned lease not removed: %v", err)
	}
}

func TestDefaultNetworkUpgrade(t *testing.T) {
	for _, name := range []string{"app", DefaultName} {
		t.Run(name, func(t *testing.T) {
			home := storage.Home(t.TempDir())
			dir := home.Path(filepath.Join("networks", name))
			if err := os.MkdirAll(dir, 0755); err != nil {
				t.Fatal(err)
			}
			const subnet = "10.89.0.0/24"
			if err := os.WriteFile(filepath.Join(dir, "subnet"), []byte(subnet), 0600); err != nil {
				t.Fatal(err)
			}
			before, err := Inspect(home, DefaultName)
			if err != nil || (before.Subnet.String() == subnet) != (name == DefaultName) {
				t.Fatalf("default subnet: %v, %v", before, err)
			}
			e, err := Join(home, DefaultName, "guest")
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			if !before.Subnet.Contains(e.Address()) {
				t.Fatalf("address %s outside %s", e.Address(), before.Subnet)
			}
			old, err := Inspect(home, name)
			if err != nil || old.Subnet.String() != subnet {
				t.Fatalf("existing subnet changed: %v, %v", old, err)
			}
		})
	}
}
