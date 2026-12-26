package main

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/internal/testguest"
	"github.com/ClarkQAQ/podkit/oci"
	"github.com/ClarkQAQ/podkit/storage"
)

func TestPlatformImageCommands(t *testing.T) {
	dir := t.TempDir()
	home := storage.Home(filepath.Join(dir, "cache"))
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: "marker", Mode: 0644}); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "root.tar"), buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	const tag = "local/app:one"
	digests := make(map[string]string)
	for _, arch := range []string{"arm64", "amd64"} {
		platform := "linux/" + arch
		img, err := oci.Import(t.Context(), bytes.NewReader(buf.Bytes()), tag, oci.Options{Home: storage.Home(t.TempDir()), Platform: platform})
		if err != nil {
			t.Fatal(err)
		}
		img.Close()
		digests[platform] = img.Digest()
		checkCLI(t, dir, 0, img.Digest()+" "+tag+"\n", "--home", "cache", "import", "--platform", arch, "root.tar", tag)
	}
	for platform, digest := range digests {
		info, err := oci.InspectImagePlatform(home, tag, platform)
		if err != nil || info.Platform != platform || info.Digest != digest {
			t.Fatalf("inspect %s: %+v, %v", platform, info, err)
		}
		data, err := json.MarshalIndent(info, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		checkCLI(t, dir, 0, string(data)+"\n", "--home", "cache", "image", "inspect", "--platform", platform, tag)
		checkCLI(t, dir, 0, digest+"\n", "images", "--home", "cache", "--platform", platform, "--no-trunc", "-q")
		checkCLI(t, dir, 0, digest+"\n", "--home", "cache", "pull", "--platform", platform, "--pull", "never", tag)
		checkCLI(t, dir, 0, "", "--home", "cache", "save", "--platform", platform, "--pull", "never", "-o", "image.tar", tag)
		checkCLI(t, dir, 0, digest+" "+tag+"\n", "--home", "offline", "load", "-i", "image.tar")
	}
	checkCLI(t, dir, 0, digests[podkit.HostPlatform()]+"\n", "--home", "offline", "pull", "--pull", "never", tag)
	for platform, digest := range digests {
		checkCLI(t, dir, 0, "Untagged: "+tag+"\nDeleted: "+digest+"\n", "--home", "offline", "rmi", "--platform", platform, tag)
	}
}

func TestPlatformContainerCommands(t *testing.T) {
	home := t.TempDir()
	ref := cacheAlpine(t, home, `{"os":"linux","architecture":"arm64"}`)
	checkCLI(t, home, 0, "aarch64\n", "--home", ".", "run", "--name", "app", "--platform", "arm64", "--network", "off", "--pull", "never", ref, "uname", "-m")
	checkCLI(t, home, 0, "", "--home", ".", "rename", "app", "dev")
	checkCLI(t, home, 0, "dev\n", "--home", ".", "ps", "-aq", "--platform", "linux/arm64")
	checkCLI(t, home, 0, "", "--home", ".", "ps", "-aq", "--platform", "linux/amd64")
	for _, action := range []string{"start", "restart", "inspect"} {
		if code, err := run([]string{"--home", home, action, "--platform", "amd64", "dev"}); code != 1 || err == nil || !strings.Contains(err.Error(), "platform mismatch") {
			t.Fatalf("%s allowed conflicting platform: %d %v", action, code, err)
		}
	}
	checkCLI(t, home, 0, "aarch64\n", "--home", ".", "start", "--pull", "never", "dev")
}

func TestPlatformFlagErrors(t *testing.T) {
	for _, args := range [][]string{
		{"run", "--platform", "linux/386", "app"},
		{"--rootfs", "root.tar", "--platform", "windows/amd64"},
		{"pull", "--platform", "bad", "app"},
		{"image", "ls", "--platform", "bad"},
		{"image", "rm", "--platform", "bad", "app"},
	} {
		if code, err := run(args); code != 2 || err == nil || !strings.Contains(err.Error(), "platform") {
			t.Fatalf("%v: %d %v", args, code, err)
		}
	}
}

func TestPlatformGuestCLI(t *testing.T) {
	home := storage.Home(t.TempDir())
	const tag = "local/alpine:both"
	machines := map[string]string{podkit.LinuxAMD64: "x86_64", podkit.LinuxARM64: "aarch64"}
	for platform := range machines {
		img, err := oci.Import(t.Context(), testguest.RootFSFor(t, platform), tag, oci.Options{Home: home, Platform: platform})
		if err != nil {
			t.Fatal(err)
		}
		img.Close()
	}
	check := func(want string, args ...string) {
		t.Helper()
		checkCLI(t, string(home), 0, want, append([]string{"--home", "."}, args...)...)
	}
	check(machines[podkit.HostPlatform()]+"\n", "run", "--network", "off", "--pull", "never", tag, "uname", "-m")
	for platform, machine := range machines {
		other := podkit.LinuxARM64
		if platform == other {
			other = podkit.LinuxAMD64
		}
		snap := machine + ".snap"
		check(machine+"\n2\n", "run", "--network", "off", "--pull", "never", "--platform", platform, "--cpus", "2", "--save", snap, tag, "sh", "-ec", "uname -m >/tmp/arch; cat /tmp/arch; grep -c '^processor' /proc/cpuinfo")
		if code, err := run([]string{"--home", string(home), "--restore", snap, "--network", "off", "--platform", other}); code != 1 || err == nil || !strings.Contains(err.Error(), "platform") {
			t.Fatalf("snapshot mismatch %s: %d %v", machine, code, err)
		}
		check(machine+"\n"+machine+"\n2\n", "--restore", snap, "--network", "off", "--", "sh", "-ec", "cat /tmp/arch; uname -m; grep -c '^processor' /proc/cpuinfo")
		check(machine+"\n", "run", "--pull", "never", "--network", "off", "--name", machine, "--platform", platform, tag, "uname", "-m")
		check(machine+"\n", "start", "--pull", "never", machine)
	}
}
