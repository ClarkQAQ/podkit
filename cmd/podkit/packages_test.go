package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// This opt-in check needs cached images and access to their package mirrors.
func TestPackageManagers(t *testing.T) {
	const apt = `apt-get update
apt-get install -y tree
test "$(dpkg-query -W -f='${Status}' tree)" = "install ok installed"`
	const pacman = `pacman -Syy --noconfirm
pacman -S --noconfirm tree
pacman -Qo /usr/bin/tree`
	runPackageImages(t, "apk update\napk add tree\napk info -W /usr/bin/tree", apt, pacman, "tree --version")
}

func TestPackageLifecycle(t *testing.T) {
	script, err := os.ReadFile("testdata/package-lifecycle.sh")
	if err != nil {
		t.Fatal(err)
	}
	runPackageImages(t, "apk update", "apt-get update", "pacman -Syy --noconfirm", string(script))
}

func runPackageImages(t *testing.T, apk, apt, pacman, check string) {
	t.Helper()
	home := os.Getenv("PODKIT_TEST_PACKAGES_HOME")
	if home == "" {
		t.Skip("set PODKIT_TEST_PACKAGES_HOME to a populated image store")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, arch := range []string{"arm64", "amd64"} {
		archImage, archInstall := "archlinux:base", pacman
		if arch == "arm64" {
			archImage = "local/archlinuxarm:latest"
			archInstall = "pacman-key --init\npacman-key --populate archlinuxarm\n" + pacman
		}
		for _, tc := range []struct{ image, install string }{
			{"alpine:3.24.4", apk},
			{"debian:13", apt},
			{"ubuntu:24.04", apt},
			{archImage, archInstall},
		} {
			t.Run(arch+"/"+tc.image, func(t *testing.T) {
				t.Parallel()
				cmd := exec.CommandContext(t.Context(), exe, "podkit", "--home", home,
					"run", "--pull", "never", "--platform", arch, tc.image, "/bin/sh", "-ec", tc.install+"\n"+check)
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("guest script: %v\n%s", err, out)
				}
				log := string(out)
				for _, issue := range []string{
					"unsandboxed", "W: Failed to fetch", "/dev/fd/63: No such file",
					"command failed to execute correctly", "Cannot open netlink socket",
				} {
					if strings.Contains(log, issue) {
						t.Fatalf("package manager reported %q\n%s", issue, out)
					}
				}
			})
		}
	}
}
