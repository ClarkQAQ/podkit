package build

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/ClarkQAQ/podkit/device"
	"github.com/ClarkQAQ/podkit/internal/filelock"
	"github.com/ClarkQAQ/podkit/internal/linux"
	"github.com/ClarkQAQ/podkit/internal/vfs"
	"github.com/ClarkQAQ/podkit/network"
	"github.com/moby/buildkit/frontend/dockerfile/instructions"
)

func (b *builder) run(s *stage, c *instructions.RunCommand) error {
	for _, flag := range c.FlagsUsed {
		if flag != "mount" {
			return fmt.Errorf("unsupported RUN flag --%s", flag)
		}
	}
	if len(c.Files) != 0 {
		return errors.New("RUN heredocs are unsupported")
	}
	args := s.argv(c.ShellDependantCmdLine)
	if len(args) == 0 {
		return errors.New("missing command")
	}
	mounts := instructions.GetMounts(c)
	byID := map[string]*instructions.Mount{}
	for _, m := range mounts {
		if m.Type != instructions.MountTypeCache {
			return fmt.Errorf("unsupported mount type %q", m.Type)
		}
		if m.From != "" || m.Source != "" || m.UID != nil || m.GID != nil {
			return errors.New("cache mounts do not support from, source, uid or gid")
		}
		m.Target = path.Clean(m.Target)
		if !path.IsAbs(m.Target) || m.Target == "/" {
			return fmt.Errorf("invalid cache target %q", m.Target)
		}
		if m.CacheID == "" {
			m.CacheID = m.Target
		}
		if m.CacheSharing == "" {
			m.CacheSharing = instructions.MountSharingShared
		}
		if prev := byID[m.CacheID]; prev != nil && prev.CacheSharing != m.CacheSharing {
			return fmt.Errorf("conflicting sharing modes for cache %q", m.CacheID)
		}
		byID[m.CacheID] = m
	}
	return b.cached(s, c.String(), digest(args, mounts), func(fs *vfs.FS) error {
		// Acquire locks in stable order even when two recipes mount the
		// same pair of caches in opposite order.
		dirs := map[string]string{}
		for _, id := range slices.Sorted(maps.Keys(byID)) {
			dir, lease, err := b.mountDir(byID[id])
			if lease != nil {
				defer lease.Close()
			}
			if err != nil {
				return err
			}
			dirs[id] = dir
		}
		var k *linux.Kernel
		cleanup, err := fs.TemporarySetup(func() error {
			for _, m := range mounts {
				if err := fs.Mount(dirs[m.CacheID], m.Target, m.ReadOnly); err != nil {
					return fmt.Errorf("mount cache %s: %w", m.Target, err)
				}
			}
			var err error
			k, err = linux.New(b.ctx, fs, linux.Options{
				Platform: b.Platform, CPUs: 2, MemoryMiB: 1024,
				Devices: device.New(fs), Network: &network.Config{Mode: network.Direct},
			})
			return err
		})
		if err != nil {
			fs.Close()
			return err
		}
		defer cleanup()
		cmd := linux.Command{
			Path: args[0], Args: args[1:], Env: s.environment(), Dir: s.config.WorkingDir,
			User: s.config.User, MergeStderr: true,
		}
		cmd.EnableUserSwitch()
		p, err := k.Spawn(b.ctx, cmd)
		if err != nil {
			return errors.Join(err, k.Close())
		}
		p.Stdin.Close()
		output := make(chan error, 1)
		go func() {
			_, err := io.Copy(b.Output, p.Stdout)
			output <- err
		}()
		end, err := p.Wait()
		if err = errors.Join(err, k.Close(), <-output, b.ctx.Err()); err != nil {
			return err
		}
		if end.ExitCode != 0 {
			return fmt.Errorf("exit code %d", end.ExitCode)
		}
		return nil
	})
}

func (b *builder) mountDir(m *instructions.Mount) (string, *os.File, error) {
	root := filepath.Join(b.cache, "mounts", digest(b.Platform, m.CacheID))
	if err := os.MkdirAll(root, 0755); err != nil {
		return "", nil, err
	}
	mode := os.FileMode(0755)
	if m.Mode != nil {
		mode = os.FileMode(*m.Mode & 0777)
	}
	for slot := 0; ; {
		dir := filepath.Join(root, strconv.Itoa(slot))
		if m.CacheSharing == instructions.MountSharingShared {
			return dir, nil, os.MkdirAll(dir, mode)
		}
		f, err := os.OpenFile(dir+".lock", os.O_RDWR|os.O_CREATE, 0600)
		if err != nil {
			return "", nil, err
		}
		ok, err := filelock.TryLease(f)
		if ok {
			return dir, f, os.MkdirAll(dir, mode)
		}
		f.Close()
		if err != nil {
			return "", nil, err
		}
		if m.CacheSharing == instructions.MountSharingPrivate {
			slot++
			continue
		}
		select {
		case <-b.ctx.Done():
			return "", nil, b.ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}
