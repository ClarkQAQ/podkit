package main

import (
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ClarkQAQ/podkit/oci"
	"github.com/ClarkQAQ/podkit/storage"
)

func TestContainerIPReservations(t *testing.T) {
	home := t.TempDir()
	ref := cacheAlpine(t, home, `{"os":"linux","architecture":"arm64"}`)
	cli := func(want string, args ...string) {
		t.Helper()
		checkCLI(t, home, 0, want, append([]string{"--home", "."}, args...)...)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	output := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), exe, append([]string{"podkit", "--home", home}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%q: %v, %s", args, err, out)
		}
		return string(out)
	}

	first := output("run", "--name", "first", "--pull", "never", ref, "hostname", "-i")
	second := output("run", "--name", "second", "--pull", "never", ref, "hostname", "-i")
	temp := output("run", "--pull", "never", ref, "hostname", "-i")
	if first == second || first == temp || second == temp {
		t.Fatalf("reused a stopped container's IP: first=%q second=%q anonymous=%q", first, second, temp)
	}
	cli(second, "start", "second")
	cli(first, "start", "first")

	const ip = "10.89.0.42"
	cli(ip+"\n", "run", "--name", "app", "--ip", ip, "--pull", "never", ref, "hostname", "-i")
	cli("", "rename", "app", "renamed")
	var info networkInfo
	if err := json.Unmarshal([]byte(output("inspect", "renamed")), &info); err != nil || info.IPAddress != ip {
		t.Fatalf("stopped container IP: %q, %v", info.IPAddress, err)
	}
	if code, err := run([]string{"--home", home, "run", "--ip", ip, "--pull", "never", ref, "true"}); code == 0 || err == nil {
		t.Fatalf("claimed reserved IP: exit %d, %v", code, err)
	}
	cli(ip+"\n", "start", "renamed")
	cli("renamed\n", "rm", "renamed")
	cli(ip+"\n", "run", "--ip", ip, "--pull", "never", ref, "hostname", "-i")
}

func TestDetachedContainerIP(t *testing.T) {
	home := storage.Home(t.TempDir())
	ref := cacheAlpine(t, string(home), `{"os":"linux","architecture":"arm64"}`)
	t.Cleanup(func() {
		if c, err := oci.InspectContainer(home, "dev"); err == nil && c.Running {
			if err := stopContainer(c, 0); err != nil {
				t.Error(err)
			}
		}
	})
	cli := func(want string, args ...string) {
		t.Helper()
		checkCLI(t, string(home), 0, want, append([]string{"--home", "."}, args...)...)
	}
	const ip = "10.89.0.42"
	checkList := func(status, wantNetwork, wantIP string) {
		t.Helper()
		var table strings.Builder
		opts := listOptions{all: status == "stopped"}
		if err := opts.printContainers(&table, home); err != nil {
			t.Fatal(err)
		}
		header, row, _ := strings.Cut(table.String(), "\n")
		cols := strings.Split(row, "\t")
		if header != "NAME\tIMAGE\tIMAGE ID\tSTATUS\tNETWORK\tIP\tSIZE\tPORTS\tPLATFORM" ||
			len(cols) != 9 || strings.TrimSpace(cols[8]) != "linux/arm64" || cols[0] != "dev" || cols[3] != status || cols[4] != wantNetwork || cols[5] != wantIP {
			t.Fatalf("%s container list: %q", status, table.String())
		}
	}
	cli("dev\n", "run", "-d", "--name", "dev", "--ip", ip, "--pull", "never", ref, "sleep", "60")
	// Simulate a running container launched before IPs were persisted.
	dir := home.Path("containers/dev")
	cfg, err := readLaunch(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg.IPAddress = netip.Addr{}
	if err := writeJSON(filepath.Join(dir, "launch.json"), cfg); err != nil {
		t.Fatal(err)
	}
	checkList("running", "podkit", ip)
	cli("dev\n", "stop", "-t", "0", "dev")
	checkList("stopped", "podkit", ip)
	cli("dev\n", "start", "dev")
	cli(ip+"/32\n", "exec", "dev", "sh", "-c", eth0IPv4)
	cli("dev\n", "restart", "-t", "0", "dev")
	cli(ip+"\n", "exec", "dev", "hostname", "-i")
	cli("dev\n", "stop", "-t", "0", "dev")
	cli("dev\n", "run", "-d", "--name", "dev", "--network", "direct", ref, "sleep", "60")
	checkList("running", "direct", "10.0.2.15")
	cli("dev\n", "stop", "-t", "0", "dev")
	checkList("stopped", "direct", "-")
	cli("app\n", "network", "create", "app")
	cli("", "run", "--name", "dev", "--network", "app", "--ip", "10.89.1.42", ref, "true")
	checkList("stopped", "app", "10.89.1.42")
	cli("", "run", "--name", "dev", "--network", "wss://localhost/", ref, "true")
	checkList("stopped", "wisp", "-")
}

func TestChangeContainerIP(t *testing.T) {
	home := t.TempDir()
	ref := cacheAlpine(t, home, `{"os":"linux","architecture":"arm64"}`)
	cli := func(want string, args ...string) {
		t.Helper()
		checkCLI(t, home, 0, want, append([]string{"--home", "."}, args...)...)
	}
	cli("10.89.0.42\n", "run", "--name", "dev", "--ip", "10.89.0.42", ref, "hostname", "-i")
	cli("10.89.0.42\n", "run", "--name", "dev", ref, "hostname", "-i")
	if code, err := run([]string{"--home", home, "run", "--name", "dev", "--ip", "10.89.0.43", ref, "/missing"}); code == 0 || err == nil {
		t.Fatalf("invalid process: exit %d, %v", code, err)
	}
	cli("10.89.0.42\n", "start", "dev")
	cli("10.89.0.43\n", "run", "--name", "dev", "--ip", "10.89.0.43", ref, "hostname", "-i")
	cli("10.89.0.42\n", "run", "--ip", "10.89.0.42", ref, "hostname", "-i")
	cli("app\n", "network", "create", "app")
	cli("10.89.1.42\n", "run", "--name", "dev", "--network", "app", "--ip", "10.89.1.42", ref, "hostname", "-i")
	cli("10.89.1.42\n", "start", "dev")
	cli("10.89.0.43\n", "run", "--ip", "10.89.0.43", ref, "hostname", "-i")
	for _, mode := range []string{"off", "direct", "socks5://localhost", "ws://localhost/"} {
		checkCLI(t, home, 2, "--ip requires a local network\n", "--home", ".", "run", "--network", mode, "--ip", "10.89.0.2", ref)
	}
}
