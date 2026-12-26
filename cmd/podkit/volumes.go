package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/internal/filelock"
	"github.com/ClarkQAQ/podkit/storage"
)

type volumeMount struct {
	Name     string `json:"name"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only,omitempty"`
	NoCopy   bool   `json:"nocopy,omitempty"`
}

func volumeDir(home storage.Home, name string) (string, error) {
	if !filepath.IsLocal(name) || filepath.Base(name) != name || strings.HasPrefix(name, ".") {
		return "", fmt.Errorf("invalid volume name %q", name)
	}
	base, err := home.Managed()
	if err != nil {
		return "", err
	}
	return base.Path(filepath.Join("volumes", name)), nil
}

func createVolume(home storage.Home, name, project string, external bool) error {
	dir, err := volumeDir(home, name)
	if err != nil {
		return err
	}
	root := filepath.Dir(dir)
	if err := os.MkdirAll(root, 0755); err != nil {
		return err
	}
	return filelock.WithStore(root, os.O_CREATE|os.O_RDWR, func() error {
		owner, err := os.ReadFile(filepath.Join(dir, "project"))
		if err == nil {
			if !external && string(owner) != project {
				return fmt.Errorf("volume %q belongs to project %q", name, owner)
			}
			return nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if external {
			return fmt.Errorf("external volume %q not found", name)
		}
		stage, err := os.MkdirTemp(root, ".create-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(stage)
		if err := os.WriteFile(filepath.Join(stage, "project"), []byte(project), 0600); err != nil {
			return err
		}
		return os.Rename(stage, dir)
	})
}

func removeVolume(home storage.Home, name, project string) error {
	dir, err := volumeDir(home, name)
	if err != nil {
		return err
	}
	root := filepath.Dir(dir)
	return filelock.WithStore(root, os.O_RDONLY, func() error {
		owner, err := os.ReadFile(filepath.Join(dir, "project"))
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if string(owner) != project {
			return fmt.Errorf("volume %q belongs to project %q", name, owner)
		}
		containers := filepath.Join(filepath.Dir(root), "containers")
		files, err := os.ReadDir(containers)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		for _, f := range files {
			if !f.IsDir() {
				continue
			}
			cfg, err := readLaunch(filepath.Join(containers, f.Name()))
			if err != nil {
				return err
			}
			for _, m := range cfg.Volumes {
				if m.Name == name {
					return fmt.Errorf("volume %q in use by %s", name, f.Name())
				}
			}
		}
		return os.RemoveAll(dir)
	})
}

func volumeMounts(home storage.Home, volumes []volumeMount) ([]podkit.Volume, error) {
	out := make([]podkit.Volume, 0, len(volumes))
	for _, m := range volumes {
		dir, err := volumeDir(home, m.Name)
		if err != nil {
			return nil, err
		}
		if _, err := os.Stat(filepath.Join(dir, "project")); err != nil {
			return nil, fmt.Errorf("volume %q: %w", m.Name, err)
		}
		out = append(out, podkit.Volume{Dir: dir, GuestPath: m.Target, ReadOnly: m.ReadOnly, NoCopy: m.NoCopy})
	}
	return out, nil
}
