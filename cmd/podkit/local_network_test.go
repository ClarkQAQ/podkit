package main

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/ClarkQAQ/podkit/network/local"
	"github.com/ClarkQAQ/podkit/oci"
	"github.com/ClarkQAQ/podkit/storage"
)

func TestMultipleNetworkContainer(t *testing.T) {
	home := storage.Home(t.TempDir())
	ref := cacheAlpine(t, string(home), `{"os":"linux","architecture":"arm64"}`)
	if _, err := local.Create(home, "front"); err != nil {
		t.Fatal(err)
	}
	if _, err := local.CreateSubnet(home, "back", netip.MustParsePrefix("172.23.0.0/20")); err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("172.23.5.0")
	cfg := launchConfig{
		Args: []string{"sleep", "120"}, Hostname: "origin",
		Networks: []local.Attachment{
			{Name: "front", Aliases: []string{"public"}, Reserved: []netip.Addr{netip.MustParseAddr("10.89.1.2")}},
			{Name: "back", IPAddress: ip, Aliases: []string{"private"}},
		},
	}
	other, err := local.JoinContainer(home, "back", "taken", ip)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if endpoints, err := cfg.joinNetworks(home, "api", false); err == nil {
		endpoints.Close()
		t.Fatal("joined both networks despite a conflicting IP")
	}
	if n, err := local.Inspect(home, "front"); err != nil || len(n.Members) != 0 {
		t.Fatalf("leaked network lease: %v, %v", n, err)
	}
	if err := other.Close(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if c, err := oci.InspectContainer(home, "api"); err == nil && c.Running {
			if err := stopContainer(c, 0); err != nil {
				t.Error(err)
			}
		}
	})
	if err := startDetached(t.Context(), home, "api", ref, "", cfg); err != nil {
		t.Fatal(err)
	}
	cli := func(want string, args ...string) {
		t.Helper()
		checkCLI(t, string(home), 0, want, append([]string{"--home", "."}, args...)...)
	}
	check := func(running bool) {
		t.Helper()
		c, err := oci.InspectContainer(home, "api")
		if err != nil || c.Running != running {
			t.Fatalf("container state: %+v, %v", c, err)
		}
		saved, err := readLaunch(c.Dir)
		if err != nil {
			t.Fatal(err)
		}
		n := containerNetwork(c, saved)
		if len(n.Networks) != 2 || n.IPAddress != "10.89.1.3" || len(n.Networks[0].Reserved) != 0 || n.Networks[1].IPAddress != ip ||
			n.Networks[0].RequestedIP.IsValid() || n.Networks[1].RequestedIP != ip {
			t.Fatalf("network configuration: %+v", n)
		}
		var table strings.Builder
		if err := (listOptions{all: !running}).printContainers(&table, home); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(table.String(), "\tfront,back\t10.89.1.3,172.23.5.0\t") {
			t.Fatal(table.String())
		}
		for _, a := range n.Networks {
			if err := local.CheckContainerAddress(home, a.Name, "other", a.IPAddress); err == nil {
				t.Errorf("%s is not reserved", a.IPAddress)
			}
		}
	}
	check(true)
	cli("10.89.1.3/24 eth0\n172.23.5.0/20 eth1\n", "exec", "api", "sh", "-ec",
		`ip -4 addr | awk '$1 == "inet" && $NF ~ /^eth/ {print $2, $NF}'`)
	cli("api\n", "stop", "-t", "0", "api")
	check(false)
	cli("api\n", "start", "api")
	check(true)
}

const eth0IPv4 = `ip -4 a | awk '$1 == "inet" && $NF == "eth0" { print $2 }'`

func TestLocalNetworkContainers(t *testing.T) {
	t.Run("default", func(t *testing.T) { testLocalNetwork(t, "podkit") })
	t.Run("custom", func(t *testing.T) { testLocalNetwork(t, "mynet") })
}

func testLocalNetwork(t *testing.T, name string) {
	home := storage.Home(t.TempDir())
	ref := cacheAlpine(t, string(home), `{"os":"linux","architecture":"arm64"}`)
	cli := func(want string, args ...string) {
		t.Helper()
		checkCLI(t, string(home), 0, want, append([]string{"--home", "."}, args...)...)
	}
	prefix := []string{"run", "--pull", "never"}
	if name != "podkit" {
		cli(name+"\n", "network", "create", name)
		prefix = append(prefix, "--network", name)
	}
	runOnNetwork := func(want string, args ...string) {
		t.Helper()
		cli(want, append(prefix, args...)...)
	}
	t.Cleanup(func() {
		if c, err := oci.InspectContainer(home, "web"); err == nil && c.Running {
			if err := stopContainer(c, 0); err != nil {
				t.Error(err)
			}
		}
	})
	runOnNetwork("web\n", "-d", "--name", "web", "--hostname", "origin", "--network-alias", "www", ref,
		"nc", "-lk", "-s", "0.0.0.0", "-p", "8080", "-e", "/bin/echo", "hello")
	connect := func(hosts ...string) local.Info {
		t.Helper()
		cli("hello\n", "exec", "web", "sh", "-ec", `
			for i in $(seq 1 50); do
				nc -w 1 127.0.0.1 8080 2>/dev/null && exit 0
				sleep 0.02
			done
			exit 1`)
		for _, host := range hosts {
			runOnNetwork("hello\n", ref, "timeout", "-s", "KILL", "3", "nc", host, "8080")
		}
		info, err := local.Inspect(home, name)
		if err != nil {
			t.Fatal(err)
		}
		if len(info.Members) != 1 {
			t.Fatalf("expected only web after client exit: %+v", info.Members)
		}
		web := info.Members[0]
		if web.Name != "web" || !slices.Contains(web.Aliases, "www") || !info.Subnet.Contains(web.Address) {
			t.Fatalf("unexpected network member: %+v", web)
		}
		cli(web.Address.String()+"/32\n", "exec", "web", "sh", "-ec", eth0IPv4)
		return info
	}
	info := connect("web", "origin", "www")
	web := info.Members[0]
	runOnNetwork("3 packets transmitted, 3 packets received, 0% packet loss\n", ref, "sh", "-ec", `
		timeout -s KILL 3 ping -c 3 -i 0.05 -W 1 "$1" | grep 'packets transmitted'`, "sh", "www."+name)
	c, err := oci.InspectContainer(home, "web")
	if err != nil {
		t.Fatal(err)
	}
	if ip := containerNetwork(c, launchConfig{}).IPAddress; ip != web.Address.String() {
		t.Fatalf("expected live IP %s, got %q", web.Address, ip)
	}
	cfg, err := readLaunch(c.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Network != name || cfg.Hostname != "origin" || !slices.Equal(cfg.NetworkAliases, []string{"www"}) {
		t.Fatalf("saved launch settings: %+v", cfg)
	}
	data, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	cli(string(data)+"\n", "network", "inspect", name)
	if name != "podkit" {
		checkCLI(t, string(home), 1, "network \"mynet\" is in use by \"web\"\n", "--home", ".", "network", "rm", "mynet")
		cli("", "run", "--network", "podkit", "--pull", "never", ref, "sh", "-ec", `
			if getent hosts web || getent hosts origin || getent hosts www; then exit 1; fi
			if timeout -s KILL 1 nc "$1" 8080 2>/dev/null; then exit 1; fi`, "sh", web.Address.String())
	}
	cli("web\n", "stop", "-t", "0", "web")
	cli("web\n", "start", "-d", "--pull", "never", "web")
	connect("www", "origin")
	cli("web\n", "restart", "-t", "0", "--pull", "never", "web")
	connect("www."+name, "origin."+name)
	cli("web\n", "stop", "-t", "0", "web")
	if info, err := local.Inspect(home, name); err != nil || len(info.Members) != 0 {
		t.Fatalf("expected empty network: %+v, %v", info, err)
	}
	if name != "podkit" {
		cli(name+"\n", "network", "rm", name)
	}
}

func TestLocalNetworkOptOut(t *testing.T) {
	home := t.TempDir()
	ref := cacheAlpine(t, home, `{"os":"linux","architecture":"arm64"}`)
	for _, tc := range []struct{ name, mode, want string }{
		{"direct", "direct", "10.0.2.15/32\n"},
		{"off", "off", ""},
		{"socks", "socks5://localhost", "10.0.2.16/32\n"},
		{"wisp", "ws://localhost/", "10.0.2.16/32\n"},
	} {
		checkCLI(t, home, 0, tc.want, "--home", ".", "run", "--name", tc.name, "--network", tc.mode, "--pull", "never", ref,
			"sh", "-c", eth0IPv4)
		checkCLI(t, home, 0, tc.want, "--home", ".", "start", "--pull", "never", tc.name)
	}
}

func TestLocalNetworkLaunchErrors(t *testing.T) {
	home := storage.Home(t.TempDir())
	if _, err := local.Create(home, "app"); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"direct", "off"} {
		checkCLI(t, string(home), 2, "--network-alias requires a local network\n",
			"--home", ".", "run", "--network", mode, "--network-alias", "db", "--pull", "never", "missing:latest")
	}
	checkCLI(t, string(home), 1, "network \"missing\" not found\n",
		"--home", ".", "run", "--network", "missing", "--pull", "never", "missing:latest")
	code, err := run([]string{"--home", string(home), "run", "--network", "app", "--pull", "never", "missing:latest"})
	if err == nil || code != 1 {
		t.Fatalf("expected image lookup failure, got exit %d, err %v", code, err)
	}
	if err := local.Remove(home, "app"); err != nil {
		t.Fatal(err)
	}
}
