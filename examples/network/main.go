// Command network connects two Alpine guests using a local DNS alias.
package main

import (
	"context"
	"crypto/rand"
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/network"
	"github.com/ClarkQAQ/podkit/network/local"
	"github.com/ClarkQAQ/podkit/oci"
	"github.com/ClarkQAQ/podkit/storage"
)

func main() {
	home := flag.String("home", "./state", "PodKit data directory")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := run(ctx, storage.Home(*home)); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, home storage.Home) error {
	mesh, err := local.Create(home, "sdk-"+rand.Text()[:10])
	if err != nil {
		return err
	}
	defer local.Remove(home, mesh.Name)

	serverNet, err := local.Join(home, mesh.Name, "server", "api")
	if err != nil {
		return err
	}
	defer serverNet.Close()
	clientNet, err := local.Join(home, mesh.Name, "client")
	if err != nil {
		return err
	}
	defer clientNet.Close()

	open := func(endpoint *local.Endpoint, args ...string) (*podkit.VM, podkit.Command, error) {
		opts := oci.Options{Home: home, Args: args}
		cfg := podkit.Config{Network: &network.Config{Tunnel: endpoint}}
		return oci.Open(ctx, "alpine:3.22", opts, cfg)
	}
	server, listen, err := open(serverNet, "nc", "-l", "-s", "0.0.0.0", "-p", "8080", "-e", "/bin/echo", "hello")
	if err != nil {
		return err
	}
	defer server.Close()
	client, dial, err := open(clientNet, "nc", "-w", "1", "api", "8080")
	if err != nil {
		return err
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	proc, err := server.Spawn(ctx, listen)
	if err != nil {
		return err
	}
	defer proc.Close()

	// The client may start before nc is listening.
	result, err := client.Exec(ctx, dial, nil)
	for err == nil && result.ExitCode != 0 && ctx.Err() == nil {
		time.Sleep(20 * time.Millisecond)
		result, err = client.Exec(ctx, dial, nil)
	}
	if err != nil {
		return err
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("client exited with status %d: %s", result.ExitCode, result.Stderr)
	}
	exit, err := proc.Wait()
	if err != nil {
		return err
	}
	if exit.ExitCode != 0 {
		_, stderr := proc.Output()
		return fmt.Errorf("server exited with status %d: %s", exit.ExitCode, stderr)
	}
	_, err = os.Stdout.Write(result.Stdout)
	return err
}
