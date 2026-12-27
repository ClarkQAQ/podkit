// Command persist reopens a named container to read a file written by a previous VM.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"log"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/oci"
	"github.com/ClarkQAQ/podkit/storage"
)

func main() {
	home := flag.String("home", "./state", "PodKit data directory")
	flag.Parse()
	if err := run(context.Background(), storage.Home(*home)); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, home storage.Home) error {
	opts := oci.Options{Home: home, Name: "sdk-counter"}
	opts.Args = []string{"sh", "-c", "echo visit >> /root/visits"}
	cfg := podkit.Config{RootFSSizeBytes: new(int64(1 << 30))}
	vm, cmd, err := oci.Open(ctx, "alpine:3.22", opts, cfg)
	if err != nil {
		return err
	}
	result, err := vm.Exec(ctx, cmd, nil)
	if err = errors.Join(err, vm.Close()); err != nil {
		return err
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("guest exited with status %d: %s", result.ExitCode, result.Stderr)
	}

	// Reopen the same disk and read the file without starting a guest command.
	opts.Pull, opts.Args = oci.PullNever, nil
	vm, _, err = oci.Open(ctx, "", opts, podkit.Config{})
	if err != nil {
		return err
	}
	data, err := vm.Files.ReadFile(ctx, "/root/visits")
	if err = errors.Join(err, vm.Close()); err != nil {
		return err
	}
	fmt.Printf("visits=%d\n", bytes.Count(data, []byte("\n")))
	return nil
}
