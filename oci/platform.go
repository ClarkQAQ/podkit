package oci

import (
	"fmt"

	"github.com/ClarkQAQ/podkit"

	v1 "github.com/google/go-containerregistry/pkg/v1"
)

// Preserve an omitted request until we know whether the source has a
// single platform, is a multi-platform index or is an untyped filesystem.
func requestedPlatform(requests ...string) (string, error) {
	var platform string
	for _, request := range requests {
		if request == "" {
			continue
		}
		p, err := podkit.ResolvePlatform(request)
		if err != nil {
			return "", err
		}
		if err := matchPlatform(platform, p); err != nil {
			return "", err
		}
		platform = p
	}
	return platform, nil
}

func matchPlatform(request, actual string) error {
	if request != "" && request != actual {
		return fmt.Errorf("platform mismatch: requested %s, got %s", request, actual)
	}
	return nil
}

func configPlatform(c v1.ConfigFile) string {
	return c.OS + "/" + c.Architecture
}

func lookupPlatforms(request string) []string {
	if request != "" {
		return []string{request}
	}
	if podkit.HostPlatform() == podkit.LinuxAMD64 {
		return []string{podkit.LinuxAMD64, podkit.LinuxARM64}
	}
	return []string{podkit.LinuxARM64, podkit.LinuxAMD64}
}

func selectPlatform[T any](request string, variants map[string]T) string {
	if request != "" {
		return request
	}
	if len(variants) == 1 {
		for p := range variants {
			return p
		}
	}
	return podkit.HostPlatform()
}
