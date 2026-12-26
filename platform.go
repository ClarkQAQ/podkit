package podkit

import (
	"fmt"
	"runtime"
)

const (
	LinuxARM64 = "linux/arm64"
	LinuxAMD64 = "linux/amd64"
)

var hostPlatform = "linux/" + runtime.GOARCH

// HostPlatform is the default Linux guest platform for this host.
func HostPlatform() string { return hostPlatform }

// ResolvePlatform normalizes an optional guest platform for image selection.
func ResolvePlatform(platform string) (string, error) {
	switch platform {
	case "":
		return HostPlatform(), nil
	case LinuxARM64, LinuxAMD64:
		return platform, nil
	case "arm64", "amd64":
		return "linux/" + platform, nil
	}
	return "", fmt.Errorf("unsupported platform %q (want linux/arm64 or linux/amd64)", platform)
}

func boundPlatform(request, bound string) (string, error) {
	if bound != LinuxARM64 && bound != LinuxAMD64 {
		return "", fmt.Errorf("unsupported image platform %q", bound)
	}
	if request != "" && request != bound {
		return "", fmt.Errorf("platform mismatch: requested %s, image is %s", request, bound)
	}
	return bound, nil
}

// Platform returns the Linux platform selected when the VM was opened.
func (v *VM) Platform() string { return v.k.Platform }
