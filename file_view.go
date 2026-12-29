package podkit

import (
	"context"
	"errors"
	"sync"

	"github.com/ClarkQAQ/podkit/internal/vfs"
)

// FileView provides read-only access to a stopped container without a VM.
// Close the view before starting, moving or deleting its container.
type FileView struct {
	Files *Files
}

// OpenFiles reads an image or root archive, optional persistent DataDir
// and existing named volumes. No command, callback or device is started.
func OpenFiles(ctx context.Context, c Config) (*FileView, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.DataFile != "" || c.Restore != nil || len(c.Mounts) != 0 {
		return nil, errors.New("file views require a root archive or image, a directory disk and named volumes")
	}
	if c.Image != nil {
		if c.RootFS != nil {
			return nil, errors.New("choose only one of Image or RootFS")
		}
		if src, ok := c.Image.(interface{ Platform() string }); ok {
			p, err := boundPlatform(c.Platform, src.Platform())
			if err != nil {
				return nil, err
			}
			c.Platform = p
		}
		c.RootFS = c.Image.RootFS()
	}
	platform, err := ResolvePlatform(c.Platform)
	if err != nil {
		return nil, err
	}
	f, err := vfs.Load(c.RootFS)
	if err != nil {
		return nil, err
	}
	view := &FileView{Files: &Files{access: new(sync.Mutex), fs: f, readonly: true}}
	defer func() {
		if err != nil {
			view.Close()
		}
	}()
	if c.DataDir != "" {
		if err = f.ReadDisk(c.DataDir, platform); err != nil {
			return nil, err
		}
	}
	for _, v := range c.Volumes {
		if err = f.ReadVolume(v.Dir, v.GuestPath); err != nil {
			return nil, err
		}
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	return view, nil
}

func (v *FileView) Close() error {
	d := v.Files
	d.access.Lock()
	defer d.access.Unlock()
	if d.fs == nil {
		return nil
	}
	f := d.fs
	d.fs = nil
	return f.Close()
}
