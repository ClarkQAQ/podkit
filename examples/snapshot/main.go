// Command snapshot restores a guest from a file after the original VM closes.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/oci"
	"github.com/ClarkQAQ/podkit/storage"
	"github.com/ClarkQAQ/podkit/storage/snapshot"
)

func main() {
	home := flag.String("home", "./state", "PodKit data directory")
	flag.Parse()
	if err := run(context.Background(), storage.Home(*home)); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, home storage.Home) error {
	path := home.Path("sdk.snap")
	if err := save(ctx, home, path); err != nil {
		return err
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	image, err := snapshot.Decode(data)
	if err != nil {
		return err
	}
	vm, err := podkit.Open(ctx, podkit.Config{Restore: image})
	if err != nil {
		return err
	}
	defer vm.Close()

	out, err := exec(ctx, vm, podkit.Command{Path: "cat", Args: []string{"/tmp/message"}})
	if err != nil {
		return err
	}
	_, err = fmt.Printf("restored: %s", out)
	return err
}

func save(ctx context.Context, home storage.Home, path string) error {
	vm, cmd, err := oci.Open(ctx, "alpine:3.22", oci.Options{
		Home: home,
		Args: []string{"sh", "-c", "echo hello > /tmp/message"},
	}, podkit.Config{})
	if err != nil {
		return err
	}
	defer vm.Close()
	if _, err := exec(ctx, vm, cmd); err != nil {
		return err
	}

	image, err := vm.Snapshot(ctx)
	if err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	return errors.Join(image.Encode(f), f.Close())
}

func exec(ctx context.Context, vm *podkit.VM, cmd podkit.Command) ([]byte, error) {
	result, err := vm.Exec(ctx, cmd, nil)
	if err != nil {
		return nil, err
	}
	if result.ExitCode != 0 {
		return nil, fmt.Errorf("%s exited with %d: %s", cmd.Path, result.ExitCode, result.Stderr)
	}
	return result.Stdout, nil
}
