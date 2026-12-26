// Command persist reopens a named container to read a file written by a previous VM.
package main

import (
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
	if _, err := execute(ctx, "alpine:3.22", opts); err != nil {
		return err
	}

	// An empty reference reopens the named container at its pinned image digest.
	opts.Pull = oci.PullNever
	opts.Args = []string{"sh", "-c", "wc -l < /root/visits"}
	count, err := execute(ctx, "", opts)
	if err != nil {
		return err
	}
	fmt.Printf("visits=%s", count)
	return nil
}

func execute(ctx context.Context, ref string, opts oci.Options) ([]byte, error) {
	vm, cmd, err := oci.Open(ctx, ref, opts, podkit.Config{})
	if err != nil {
		return nil, err
	}
	result, err := vm.Exec(ctx, cmd, nil)
	if err = errors.Join(err, vm.Close()); err != nil {
		return nil, err
	}
	if result.ExitCode != 0 {
		return nil, fmt.Errorf("guest exited with status %d: %s", result.ExitCode, result.Stderr)
	}
	return result.Stdout, nil
}
