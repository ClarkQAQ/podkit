// Package storage resolves host paths for PodKit runtime files.
package storage

import (
	"os"
	"path/filepath"
)

// Home is the optional base directory for data files and snapshots.
type Home string

// Managed resolves the directory for images, containers and local networks.
func (home Home) Managed() (Home, error) {
	if home == "" {
		user, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		home = Home(filepath.Join(user, ".podkit"))
	}
	dir, err := filepath.Abs(string(home))
	return Home(dir), err
}

func (h Home) Path(name string) string {
	if name == "" || h == "" || filepath.IsAbs(name) {
		return name
	}
	return filepath.Join(string(h), name)
}

// Output creates parent directories for files relative to an explicit home.
func (h Home) Output(name string) (string, error) {
	p := h.Path(name)
	if h != "" && name != "" && !filepath.IsAbs(name) {
		return p, os.MkdirAll(filepath.Dir(p), 0755)
	}
	return p, nil
}
