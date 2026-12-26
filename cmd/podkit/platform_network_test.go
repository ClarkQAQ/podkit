package main

import (
	"context"
	"testing"
	"time"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/internal/testguest"
	"github.com/ClarkQAQ/podkit/network"
	"github.com/ClarkQAQ/podkit/network/local"
	"github.com/ClarkQAQ/podkit/oci"
	"github.com/ClarkQAQ/podkit/storage"
)

func TestCrossPlatformLocalNetwork(t *testing.T) {
	home := storage.Home(t.TempDir())
	const tag = "local/alpine:network"
	machines := map[string]string{podkit.LinuxARM64: "aarch64", podkit.LinuxAMD64: "x86_64"}
	for platform := range machines {
		img, err := oci.Import(t.Context(), testguest.RootFSFor(t, platform), tag, oci.Options{Home: home, Platform: platform})
		if err != nil {
			t.Fatal(err)
		}
		img.Close()
	}
	mesh, err := local.Create(home, "mesh")
	if err != nil {
		t.Fatal(err)
	}
	const listen = `
nc -lk -s 0.0.0.0 -p 8080 -e /bin/sh -ec '
	read -r request
	echo "$(uname -m) tcp $request"
' </dev/null >/dev/null 2>/tmp/tcp.err &
tcp=$!
nc -lu -s 0.0.0.0 -p 8081 -e /bin/sh -ec '
	request=$(dd bs=64 count=1 2>/dev/null)
	echo "$(uname -m) udp $request"
' </dev/null >/dev/null 2>/tmp/udp.err &
udp=$!
until grep -q ':1F90 ' /proc/net/tcp && grep -q ':1F91 ' /proc/net/udp; do
	kill -0 "$tcp" && kill -0 "$udp" || { cat /tmp/*.err >&2; exit 1; }
	sleep 0.01
done`
	for _, server := range []string{podkit.LinuxARM64, podkit.LinuxAMD64} {
		client := podkit.LinuxAMD64
		if server == client {
			client = podkit.LinuxARM64
		}
		t.Run(machines[client]+"-to-"+machines[server], func(t *testing.T) {
			ep, err := local.Join(home, mesh.Name, "server", "api")
			if err != nil {
				t.Fatal(err)
			}
			defer ep.Close()
			opts := oci.Options{Home: home, Platform: server, Pull: oci.PullNever}
			vm, _, err := oci.Open(t.Context(), tag, opts, podkit.Config{Network: &network.Config{Tunnel: ep}})
			if err != nil {
				t.Fatal(err)
			}
			defer vm.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			res, err := vm.Exec(ctx, podkit.Command{Path: "/bin/sh", Args: []string{"-ec", listen}}, nil)
			if err != nil || res.ExitCode != 0 {
				t.Fatalf("start %s listeners: %+v, %v, %s", server, res.Exit, err, res.Stderr)
			}
			run := func(net, script, want string) {
				t.Helper()
				checkCLI(t, string(home), 0, want, "--home", ".", "run", "--pull", "never", "--platform", client,
					"--network", net, tag, "sh", "-ec", script, "sh", ep.Address().String())
			}
			run(local.DefaultName, `
if getent hosts api || getent hosts server; then exit 1; fi
if timeout -s KILL 1 nc "$1" 8080 </etc/hostname 2>/dev/null; then exit 1; fi
# This datagram must not reach the one-shot UDP listener.
timeout -s KILL 5 nc -u "$1" 8081 -e /bin/echo isolated
uname -m`, machines[client]+"\n")
			tcp := machines[server] + " tcp " + machines[client] + "\n"
			udp := machines[server] + " udp " + machines[client] + "\n"
			run(mesh.Name, `
getent hosts api.mesh | awk '{print $1}'
uname -m | timeout -s KILL 5 nc api 8080
timeout -s KILL 5 nc -u server 8081 -e /bin/sh -ec 'uname -m; dd bs=64 count=1 >/tmp/reply 2>/dev/null'
cat /tmp/reply`, ep.Address().String()+"\n"+tcp+udp)
		})
	}
}
