package oci

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/internal/vfs"
	"github.com/ClarkQAQ/podkit/storage"

	"github.com/google/go-containerregistry/pkg/name"
)

// ContainerInfo describes a named container and its persistent writable layer.
type ContainerInfo struct {
	Platform  string    `json:"platform"`
	Name      string    `json:"name"`
	Reference string    `json:"reference"`
	Digest    string    `json:"digest"`
	Dir       string    `json:"dir"`
	Created   time.Time `json:"created"`
	Running   bool      `json:"running"`
	Size      int64     `json:"size"`
}

func readBinding(dir string) (binding, name.Digest, error) {
	var b binding
	data, err := os.ReadFile(filepath.Join(dir, "image.json"))
	if err != nil {
		return b, name.Digest{}, err
	}
	if err := json.Unmarshal(data, &b); err != nil {
		return b, name.Digest{}, fmt.Errorf("container %s: %w", dir, err)
	}
	if b.Version != bindingVersion {
		return b, name.Digest{}, fmt.Errorf("container %s: unsupported image binding version %d", dir, b.Version)
	}
	if b.Platform != podkit.LinuxARM64 && b.Platform != podkit.LinuxAMD64 {
		return b, name.Digest{}, fmt.Errorf("container %s: invalid platform %q", dir, b.Platform)
	}
	ref, err := name.ParseReference(b.Reference)
	if err != nil {
		return b, name.Digest{}, fmt.Errorf("container %s: invalid image reference %q", dir, b.Reference)
	}
	b.Reference = ref.Name()
	pinned, err := name.NewDigest(ref.Context().Name() + "@" + b.Digest)
	if err != nil {
		return b, name.Digest{}, fmt.Errorf("container %s: %w", dir, err)
	}
	return b, pinned, nil
}

// ListContainers returns all named containers in name order, including stopped ones.
func ListContainers(home storage.Home) ([]ContainerInfo, error) {
	return ListContainersWithOptions(home, ContainerListOptions{})
}

// ListContainerStatuses skips measuring writable layers.
func ListContainerStatuses(home storage.Home) ([]ContainerInfo, error) {
	return ListContainersWithOptions(home, ContainerListOptions{SkipSize: true})
}

// ContainerListOptions selects which containers and writable layer sizes to return.
type ContainerListOptions struct {
	Platform    string
	RunningOnly bool
	SkipSize    bool
}

// ListContainersWithOptions measures only matching containers, in name order.
func ListContainersWithOptions(home storage.Home, opts ContainerListOptions) ([]ContainerInfo, error) {
	platform, err := requestedPlatform(opts.Platform)
	if err != nil {
		return nil, err
	}
	home, err = home.Managed()
	if err != nil {
		return nil, err
	}
	var containers []ContainerInfo
	err = withStoreReadLock(home.Path("oci"), func() error {
		bindings, err := listBindings(home)
		if err != nil {
			return err
		}
		containers = bindings[:0]
		for _, c := range bindings {
			if platform != "" && c.Platform != platform {
				continue
			}
			if err := c.readStatus(); err != nil {
				return err
			}
			if opts.RunningOnly && !c.Running {
				continue
			}
			if !opts.SkipSize {
				if err := c.measureSize(); err != nil {
					return err
				}
			}
			containers = append(containers, c)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return containers, nil
}

func listBindings(home storage.Home) ([]ContainerInfo, error) {
	entries, err := os.ReadDir(home.Path("containers"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	containers := make([]ContainerInfo, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		c, err := containerBinding(home, entry.Name())
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		containers = append(containers, c)
	}
	return containers, nil
}

// InspectContainer reads the local binding, running status and writable layer size.
func InspectContainer(home storage.Home, name string) (ContainerInfo, error) {
	return inspectContainer(home, name, true)
}

// ContainerStatus reads the binding and running status without measuring Size.
func ContainerStatus(home storage.Home, name string) (ContainerInfo, error) {
	return inspectContainer(home, name, false)
}

func inspectContainer(home storage.Home, name string, size bool) (ContainerInfo, error) {
	home, err := home.Managed()
	if err != nil {
		return ContainerInfo{}, err
	}
	var c ContainerInfo
	err = withStoreReadLock(home.Path("oci"), func() error {
		var err error
		c, err = containerBinding(home, name)
		if err != nil {
			return err
		}
		if err := c.readStatus(); err != nil || !size {
			return err
		}
		return c.measureSize()
	})
	return c, err
}

func containerBinding(home storage.Home, name string) (ContainerInfo, error) {
	var c ContainerInfo
	if err := validateName(name); err != nil {
		return c, err
	}
	dir := filepath.Join(home.Path("containers"), name)
	st, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) || err == nil && !st.IsDir() {
		return c, fmt.Errorf("container %q: %w", name, os.ErrNotExist)
	}
	if err != nil {
		return c, err
	}
	meta, err := os.Lstat(filepath.Join(dir, "image.json"))
	if err != nil {
		return c, err
	}
	if !meta.Mode().IsRegular() {
		return c, fmt.Errorf("container %q has no image binding: %w", name, os.ErrNotExist)
	}
	b, _, err := readBinding(dir)
	if err != nil {
		return c, err
	}
	return ContainerInfo{Name: name, Platform: b.Platform, Reference: b.Reference, Digest: b.Digest, Dir: dir, Created: meta.ModTime()}, nil
}

func (c *ContainerInfo) readStatus() error {
	var err error
	c.Running, err = vfs.DiskInUse(filepath.Join(c.Dir, "root.ugfs"))
	return err
}

func (c *ContainerInfo) measureSize() error {
	entries, err := os.ReadDir(c.Dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() != "root.ugfs" && !strings.HasSuffix(entry.Name(), ".extent") {
			continue
		}
		info, err := entry.Info()
		if errors.Is(err, os.ErrNotExist) {
			continue // A running guest may have just retired an extent.
		}
		if err != nil {
			return err
		}
		c.Size += info.Size()
	}
	return nil
}

// RemoveContainer deletes a stopped container's binding and writable layer.
func RemoveContainer(home storage.Home, target string) error {
	return changeContainer(home, target, func(cache string, c ContainerInfo) error {
		// The binding may be the only record of an older cache's tag.
		if ref, err := name.ParseReference(c.Reference); err == nil {
			_ = rememberRef(cache, ref, c.Digest)
		}
		return os.RemoveAll(c.Dir)
	})
}

// RenameContainer moves a stopped container without changing its image digest.
func RenameContainer(home storage.Home, oldName, newName string) error {
	if err := validateName(newName); err != nil {
		return err
	}
	return changeContainer(home, oldName, func(_ string, c ContainerInfo) error {
		dest := filepath.Join(filepath.Dir(c.Dir), newName)
		if _, err := os.Lstat(dest); err == nil {
			return fmt.Errorf("container %q: %w", newName, os.ErrExist)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return os.Rename(c.Dir, dest)
	})
}

func changeContainer(home storage.Home, name string, change func(string, ContainerInfo) error) error {
	home, err := home.Managed()
	if err != nil {
		return err
	}
	cache := home.Path("oci")
	return withStoreLock(cache, func() error {
		c, err := containerBinding(home, name)
		if err != nil {
			return err
		}
		running, err := vfs.DiskBusy(filepath.Join(c.Dir, "root.ugfs"))
		if err != nil {
			return err
		}
		if running {
			return fmt.Errorf("container %q is running or open for reading", name)
		}
		return change(cache, c)
	})
}
