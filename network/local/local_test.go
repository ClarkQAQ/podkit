package local

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"

	"github.com/ClarkQAQ/podkit/storage"
)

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
