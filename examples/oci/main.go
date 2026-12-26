// Command oci runs a Linux command in an Alpine image.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/oci"
	"github.com/ClarkQAQ/podkit/storage"
)

func main() {
	home := flag.String("home", "./state", "PodKit data directory")
	platform := flag.String("platform", "", "Linux guest platform (linux/arm64 or linux/amd64)")
	flag.Parse()
	if err := run(context.Background(), storage.Home(*home), *platform, flag.Args()); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, home storage.Home, platform string, args []string) error {
	image, err := oci.Pull(ctx, "alpine:3.22", oci.Options{Home: home, Platform: platform})
	if err != nil {
		return err
	}
	defer image.Close()

	vm, err := podkit.Open(ctx, podkit.Config{Image: image})
	if err != nil {
		return err
	}
	defer vm.Close()

	if len(args) == 0 {
		args = []string{"uname", "-sm"}
	}
	result, err := vm.Exec(ctx, vm.Entrypoint(args...), nil)
	if err != nil {
		return err
	}
	os.Stdout.Write(result.Stdout)
	os.Stderr.Write(result.Stderr)
	if result.ExitCode != 0 {
		return fmt.Errorf("guest exited with status %d", result.ExitCode)
	}
	return nil
}
