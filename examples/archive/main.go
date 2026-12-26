// Command archive saves an image, reads it directly, then imports it under a local tag.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"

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
	opts := oci.Options{Home: home}
	path, err := home.Output("alpine.tar")
	if err != nil {
		return err
	}
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	defer file.Close()
	if err := oci.Save(ctx, "alpine:3.22", file, opts); err != nil {
		return err
	}

	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	saved, err := oci.Read(file)
	if err != nil {
		return err
	}
	defer saved.Close()

	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	imported, err := oci.Import(ctx, file, "local/alpine:offline", opts)
	if err != nil {
		return err
	}
	defer imported.Close()
	if imported.Digest() != saved.Digest() {
		return fmt.Errorf("image digest changed during import")
	}

	vm, err := podkit.Open(ctx, podkit.Config{Image: saved})
	if err != nil {
		return err
	}
	defer vm.Close()
	result, err := vm.Exec(ctx, vm.Entrypoint("echo", "offline"), nil)
	if err != nil {
		return err
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("guest exited with status %d: %s", result.ExitCode, result.Stderr)
	}
	_, err = os.Stdout.Write(result.Stdout)
	return err
}
