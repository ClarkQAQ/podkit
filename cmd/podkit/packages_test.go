package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// This opt-in check needs cached images and access to their package mirrors.
func TestPackageManagers(t *testing.T) {
	home := os.Getenv("PODKIT_TEST_PACKAGES_HOME")
	if home == "" {
		t.Skip("set PODKIT_TEST_PACKAGES_HOME to a populated image store")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const apt = `apt-get update
apt-get install -y tree
test "$(dpkg-query -W -f='${Status}' tree)" = "install ok installed"`
	const pacman = `pacman -Syy --noconfirm
pacman -S --noconfirm tree
pacman -Qo /usr/bin/tree`
	for _, arch := range []string{"arm64", "amd64"} {
		archImage, archInstall := "archlinux:base", pacman
		if arch == "arm64" {
			archImage = "local/archlinuxarm:latest"
			archInstall = "pacman-key --init\npacman-key --populate archlinuxarm\n" + pacman
		}
		for _, tc := range []struct{ image, install string }{
			{"alpine:3.24.4", "apk update\napk add tree\napk info -W /usr/bin/tree"},
			{"debian:13", apt},
			{"ubuntu:24.04", apt},
			{archImage, archInstall},
		} {
			t.Run(arch+"/"+tc.image, func(t *testing.T) {
				t.Parallel()
				cmd := exec.CommandContext(t.Context(), exe, "podkit", "--home", home,
					"run", "--pull", "never", "--platform", arch, tc.image, "/bin/sh", "-ec", tc.install+"\ntree --version")
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("install tree: %v\n%s", err, out)
				}
				for _, issue := range []string{"unsandboxed", "W: Failed to fetch", "/dev/fd/63: No such file"} {
					if strings.Contains(string(out), issue) {
						t.Fatalf("package manager reported %q\n%s", issue, out)
					}
				}
			})
		}
	}
}
