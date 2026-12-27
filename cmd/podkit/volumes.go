package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/internal/compose"
	"github.com/ClarkQAQ/podkit/internal/filelock"
	"github.com/ClarkQAQ/podkit/storage"
)

type volumeMount struct {
	Name     string `json:"name"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only,omitempty"`
	NoCopy   bool   `json:"nocopy,omitempty"`
}

func (cfg *launchConfig) addVolume(s string) error {
	source, target, ok := strings.Cut(s, ":")
	if !ok || source == "" || !path.IsAbs(target) {
		return errors.New("expected NAME:/GUEST[:ro]")
	}
	ro := strings.HasSuffix(target, ":ro")
	cfg.Volumes = append(cfg.Volumes, volumeMount{Name: source, Target: strings.TrimSuffix(target, ":ro"), ReadOnly: ro})
	return nil
}

type storageSizes map[string]int64

func (s storageSizes) flags(fs *flag.FlagSet) {
	set := func(target, value string) error {
		size, err := compose.ParseSize(value)
		if err != nil {
			return err
		}
		s[target] = size
		return nil
	}
	fs.Func("rootfs-size", "writable layer size", func(v string) error { return set("/", v) })
	fs.Func("mount-size", "/GUEST=SIZE (repeatable)", func(v string) error {
		i := strings.LastIndexByte(v, '=')
		if i <= 0 || !path.IsAbs(v[:i]) || path.Clean(v[:i]) == "/" {
			return errors.New("expected /GUEST=SIZE")
		}
		return set(path.Clean(v[:i]), v[i+1:])
	})
}

func (s storageSizes) limit(target string) *int64 {
	if size, ok := s[path.Clean(target)]; ok {
		return &size
	}
	return nil
}

func (s storageSizes) resolve(cfg launchConfig) error {
	if len(s) == 0 {
		return nil
	}
	targets := map[string]bool{"/": true}
	for _, m := range cfg.Mounts {
		targets[path.Clean(m.GuestPath)] = true
	}
	volumes := map[string]int64{}
	for _, v := range cfg.Volumes {
		target := path.Clean(v.Target)
		targets[target] = true
		if size, ok := s[target]; ok {
			if prev, exists := volumes[v.Name]; exists && prev != size {
				return fmt.Errorf("conflicting sizes for volume %q", v.Name)
			}
			volumes[v.Name] = size
		}
	}
	for target := range s {
		if !targets[target] {
			return fmt.Errorf("no mount at %s", target)
		}
	}
	// Apply the same limit before the first alias seeds the shared volume.
	for _, v := range cfg.Volumes {
		if size, ok := volumes[v.Name]; ok {
			s[path.Clean(v.Target)] = size
		}
	}
	return nil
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

func volumeOwner(dir string) (string, error) {
	owner, err := os.ReadFile(filepath.Join(dir, "project"))
	if errors.Is(err, os.ErrNotExist) {
		// SDK-created volumes have data but no Compose project metadata.
		if info, e := os.Stat(filepath.Join(dir, "data")); e == nil && info.IsDir() {
			return "", nil
		}
	}
	return string(owner), err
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
		owner, err := volumeOwner(dir)
		if err == nil {
			if project != "" && !external && owner != project {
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

func volumeMounts(home storage.Home, volumes []volumeMount, sizes storageSizes) ([]podkit.Volume, error) {
	out := make([]podkit.Volume, 0, len(volumes))
	for _, m := range volumes {
		dir, err := volumeDir(home, m.Name)
		if err != nil {
			return nil, err
		}
		if _, err := volumeOwner(dir); err != nil {
			return nil, fmt.Errorf("volume %q: %w", m.Name, err)
		}
		out = append(out, podkit.Volume{Dir: dir, GuestPath: m.Target, ReadOnly: m.ReadOnly, NoCopy: m.NoCopy, SizeBytes: sizes.limit(m.Target)})
	}
	return out, nil
}
