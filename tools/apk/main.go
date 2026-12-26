// Command apk verifies offline installation of Alpine's tree-2.3.2-r0
// aarch64 package on both persistent filesystem backends. For offline use,
// set PODKIT_TEST_ROOTFS to the Alpine 3.24.4 aarch64 minirootfs tar.gz.
//
//	go run ./tools/apk /path/to/tree-2.3.2-r0.apk
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/internal/testguest"
)

const checksum = "c418246d31557331f188b8bb01201323ad08d4466dbd8636ceba07c701f2776d"

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: go run ./tools/apk /path/to/tree-2.3.2-r0.apk")
		os.Exit(2)
	}
	if err := verify(context.Background(), os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func verify(ctx context.Context, file string) error {
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	if sum := fmt.Sprintf("%x", sha256.Sum256(data)); sum != checksum {
		return fmt.Errorf("unexpected tree-2.3.2-r0.apk SHA256 %s, want %s", sum, checksum)
	}
	dir, err := os.MkdirTemp("", "podkit-apk-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	// Use a writable host copy so the negative test exercises mount policy
	// without ever opening the user's original package for writing.
	pkg := filepath.Join(dir, "pkg")
	if err = os.Mkdir(pkg, 0700); err != nil {
		return err
	}
	path := filepath.Join(pkg, "tree.apk")
	if err = os.WriteFile(path, data, 0600); err != nil {
		return err
	}
	for _, mode := range []string{"file", "directory"} {
		cfg := podkit.Config{}
		if mode == "file" {
			cfg.DataFile = filepath.Join(dir, "root.ugfs")
		} else {
			cfg.DataDir = filepath.Join(dir, "root")
		}
		cfg.Mounts = []podkit.Mount{{HostPath: pkg, GuestPath: "/pkg", ReadOnly: true}}
		if err := run(ctx, cfg, `
set -ex
if apk info --installed tree; then exit 30; fi
test -s /pkg/tree.apk
if printf x >> /pkg/tree.apk; then exit 31; fi
if touch /pkg/created; then exit 32; fi
apk add --no-network --force-non-repository /pkg/tree.apk
/usr/bin/tree --version
`); err != nil {
			return fmt.Errorf("%s installation: %w", mode, err)
		}
		after, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !bytes.Equal(after, data) {
			return errors.New("guest modified read-only package")
		}
		if _, err = os.Stat(filepath.Join(pkg, "created")); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("guest created a file on a read-only mount: %v", err)
		}
		cfg.Mounts = nil
		if err := run(ctx, cfg, `
set -ex
test ! -e /pkg/tree.apk
apk info --installed tree
/usr/bin/tree --version
`); err != nil {
			return fmt.Errorf("%s reopen: %w", mode, err)
		}
		fmt.Printf("%s: tree-2.3.2-r0 installed offline, read-only mount protected, package and executable persisted\n", mode)
	}
	return nil
}

func run(ctx context.Context, cfg podkit.Config, script string) (err error) {
	cfg.Platform = podkit.LinuxARM64
	cfg.RootFS, err = testguest.Reader()
	if err != nil {
		return err
	}
	vm, err := podkit.Open(ctx, cfg)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, vm.Close()) }()
	r, err := vm.Exec(ctx, podkit.Command{Path: "/bin/sh", Args: []string{"-c", script}, User: "root"}, nil)
	if err != nil {
		return err
	}
	if r.ExitCode != 0 || !strings.Contains(string(r.Stdout), "tree v2.3.2") {
		return fmt.Errorf("exit=%d stdout=%q stderr=%q", r.ExitCode, r.Stdout, r.Stderr)
	}
	return vm.Sync(ctx)
}
