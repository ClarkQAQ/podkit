// Command service publishes a guest HTTP server on an ephemeral host port.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/oci"
	"github.com/ClarkQAQ/podkit/storage"
)

const serveOnce = `cat > /tmp/reply <<'SCRIPT'
#!/bin/sh
cr=$(printf '\r')
while IFS= read -r line && [ "$line" != "$cr" ]; do :; done
printf 'HTTP/1.0 200 OK\r\n\r\nhello from PodKit\n'
SCRIPT
chmod +x /tmp/reply
exec nc -l -s 127.0.0.1 -p 8080 -e /tmp/reply`

func main() {
	home := flag.String("home", "./state", "PodKit data directory")
	flag.Parse()
	if err := run(context.Background(), storage.Home(*home)); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, home storage.Home) error {
	opts := oci.Options{Home: home, Args: []string{"sh", "-c", serveOnce}}
	vm, cmd, err := oci.Open(ctx, "alpine:3.22", opts, podkit.Config{})
	if err != nil {
		return err
	}
	defer vm.Close()

	port, err := vm.Publish("tcp", "127.0.0.1:0", 8080)
	if err != nil {
		return err
	}
	defer port.Close()

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	proc, err := vm.Spawn(ctx, cmd)
	if err != nil {
		return err
	}
	defer proc.Close()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+port.Addr().String(), nil)
	if err != nil {
		return err
	}
	// The host port can accept connections before nc starts listening.
	resp, err := http.DefaultClient.Do(req)
	for err != nil && ctx.Err() == nil {
		time.Sleep(10 * time.Millisecond)
		resp, err = http.DefaultClient.Do(req)
	}
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("guest HTTP response: %s", resp.Status)
	}
	if _, err := io.Copy(os.Stdout, resp.Body); err != nil {
		return err
	}
	exit, err := proc.Wait()
	if err != nil {
		return err
	}
	if exit.ExitCode != 0 {
		_, stderr := proc.Output()
		return fmt.Errorf("guest exited with status %d: %s", exit.ExitCode, stderr)
	}
	return nil
}
