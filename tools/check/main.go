// Command check builds all host targets and runs the SDK, CLI and module tests.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/ClarkQAQ/podkit/internal/testguest"
	"github.com/ClarkQAQ/podkit/oci"
	"github.com/ClarkQAQ/podkit/storage"
)

const module = "github.com/ClarkQAQ/podkit"

type guest struct {
	platform, machine, archive, home string
}

func main() {
	if err := check(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func check() error {
	root, err := os.Getwd()
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "podkit-check-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	guests := []guest{{platform: "linux/arm64", machine: "aarch64"}, {platform: "linux/amd64", machine: "x86_64"}}
	for i := range guests {
		g := &guests[i]
		g.home = filepath.Join(tmp, g.machine)
		g.archive, err = testguest.PathFor(g.platform)
		if err != nil {
			return err
		}
		if err := cacheFixture(*g); err != nil {
			return fmt.Errorf("cache %s: %w", g.platform, err)
		}
	}
	for _, example := range []struct {
		name    string
		outputs []string
	}{
		{"oci", []string{"Linux %s\n"}},
		{"archive", []string{"offline\n"}},
		{"persist", []string{"visits=1\n", "visits=2\n"}},
		{"snapshot", []string{"restored: hello\n"}},
		{"service", []string{"hello from PodKit\n"}},
		{"network", []string{"hello\n"}},
	} {
		if err := sdk(root, tmp, guests, example.name, example.outputs...); err != nil {
			return fmt.Errorf("SDK %s: %w", example.name, err)
		}
	}
	var result error
	for _, system := range []string{"darwin", "linux", "windows"} {
		for _, arch := range []string{"arm64", "amd64"} {
			dir := filepath.Join(tmp, system+"-"+arch)
			if err := os.Mkdir(dir, 0700); err != nil {
				return err
			}
			fmt.Printf("build %s/%s\n", system, arch)
			cmd := goCommand(root, "build", "-mod=readonly", "-o", dir, "./...")
			cmd.Env = append(cmd.Env, "GOOS="+system, "GOARCH="+arch)
			if err := cmd.Run(); err != nil {
				result = errors.Join(result, fmt.Errorf("build %s/%s: %w", system, arch, err))
			} else if system == runtime.GOOS && arch == runtime.GOARCH {
				result = errors.Join(result, cli(tmp, executable(dir, "podkit"), guests))
			}
		}
	}
	fmt.Println("test .")
	if err := goCommand(root, "test", "-mod=readonly", "-count=1", "./...").Run(); err != nil {
		result = errors.Join(result, fmt.Errorf("test: %w", err))
	}
	return result
}

func goCommand(dir string, args ...string) *exec.Cmd {
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOWORK=off", "GOOS="+runtime.GOOS, "GOARCH="+runtime.GOARCH)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd
}

func executable(dir, name string) string {
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return filepath.Join(dir, name)
}

func cacheFixture(g guest) error {
	root, err := testguest.ReaderFor(g.platform)
	if err != nil {
		return err
	}
	img, err := oci.Import(context.Background(), root, "alpine:3.22", oci.Options{Home: storage.Home(g.home), Platform: g.platform})
	if err != nil {
		return err
	}
	return img.Close()
}

func sdk(root, tmp string, guests []guest, name string, outputs ...string) error {
	fmt.Println("SDK", name)
	dir := filepath.Join(tmp, "sdk-"+name)
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	if err := goCommand(dir, "mod", "init", "example.org/"+name).Run(); err != nil {
		return err
	}
	if err := goCommand(dir, "mod", "edit", "-require="+module+"@v0.0.0", "-replace="+module+"="+root).Run(); err != nil {
		return err
	}
	if err := os.CopyFS(dir, os.DirFS(filepath.Join(root, "examples", name))); err != nil {
		return err
	}
	list := goCommand(dir, "list", "-mod=mod", "-deps", ".")
	var packages bytes.Buffer
	list.Stdout = &packages
	if err := list.Run(); err != nil {
		return err
	}
	deps := strings.Fields(packages.String())
	if !slices.Contains(deps, module) || slices.Contains(deps, module+"/internal/testguest") {
		return errors.New("unexpected SDK or root filesystem dependencies")
	}
	bin := executable(dir, name)
	if err := goCommand(dir, "build", "-mod=readonly", "-o", bin, ".").Run(); err != nil {
		return err
	}
	if err := checkBinary(bin, guests); err != nil {
		return err
	}
	for _, g := range guests {
		for _, want := range outputs {
			if err := run(tmp, bin, []string{"--home", g.home}, "", strings.ReplaceAll(want, "%s", g.machine), "", 0); err != nil {
				return fmt.Errorf("%s: %w", g.platform, err)
			}
		}
	}
	return nil
}

func checkBinary(bin string, guests []guest) error {
	program, err := os.ReadFile(bin)
	if err != nil {
		return err
	}
	for _, g := range guests {
		data, err := os.ReadFile(g.archive)
		if err != nil {
			return err
		}
		if bytes.Contains(program, data) {
			return fmt.Errorf("unexpected %s root filesystem contents in executable", g.platform)
		}
	}
	fmt.Printf("%s: %d bytes\n", filepath.Base(bin), len(program))
	return nil
}

func cli(tmp, bin string, guests []guest) error {
	if err := checkBinary(bin, guests); err != nil {
		return err
	}
	for _, g := range guests {
		fmt.Println("offline CLI", g.platform)
		if err := guestCLI(tmp, bin, g); err != nil {
			return fmt.Errorf("%s: %w", g.platform, err)
		}
	}
	return nil
}

func guestCLI(tmp, bin string, g guest) error {
	args := []string{"--platform", g.platform, "--rootfs", g.archive, "--network", "off", "--", "/bin/sh", "-c", "cat /etc/alpine-release && uname -m && cat && echo diagnostic >&2 && exit 7"}
	if err := run(tmp, bin, args, "stdin\n", "3.24.4\n"+g.machine+"\nstdin\n", "diagnostic\n", 7); err != nil {
		return err
	}
	if err := run(tmp, bin, []string{"--rootfs", g.archive, "--platform", g.platform, "--network", "off", "--interpreter"}, "uname -m\n", g.machine+"\n", "", 0); err != nil {
		return err
	}
	for _, args := range [][]string{
		{"--image", filepath.Join(g.home, "alpine.tar"), "--network", "off", "--", "uname", "-m"},
		{"run", "--home", g.home, "--pull", "never", "--network", "off", "local/alpine:offline", "uname", "-m"},
	} {
		if err := run(tmp, bin, args, "", g.machine+"\n", "", 0); err != nil {
			return err
		}
	}
	args = []string{"--restore", filepath.Join(g.home, "sdk.snap"), "--network", "off", "--", "sh", "-c", "uname -m && cat /tmp/message"}
	return run(tmp, bin, args, "", g.machine+"\nhello\n", "", 0)
}

func run(tmp, bin string, args []string, input, stdout, stderr string, exit int) error {
	dir, err := os.MkdirTemp(tmp, "empty-*")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader(input)
	var out, diag bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &diag
	err = cmd.Run()
	var failure *exec.ExitError
	if err != nil && !errors.As(err, &failure) {
		return err
	}
	if cmd.ProcessState.ExitCode() != exit || out.String() != stdout || diag.String() != stderr {
		return fmt.Errorf("%s %q: exit %d, stdout %q, stderr %q", bin, args, cmd.ProcessState.ExitCode(), out.String(), diag.String())
	}
	return nil
}
