// Package podkit executes arm64 and amd64 Linux programs in an isolated guest filesystem.
package podkit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"

	"github.com/ClarkQAQ/podkit/device"
	"github.com/ClarkQAQ/podkit/guest/hostcmd"
	"github.com/ClarkQAQ/podkit/guest/shm"
	"github.com/ClarkQAQ/podkit/internal/linux"
	"github.com/ClarkQAQ/podkit/internal/vfs"
	"github.com/ClarkQAQ/podkit/network"
	"github.com/ClarkQAQ/podkit/storage/disk"
	"github.com/ClarkQAQ/podkit/storage/snapshot"
)

type Mount struct {
	HostPath, GuestPath string
	ReadOnly            bool
	SizeBytes           *int64 `json:",omitempty"` // Limits this mount. Nil and zero are unlimited.
}

// Volume stores named guest data separately from a container's writable layer.
type Volume struct {
	Dir, GuestPath   string
	ReadOnly, NoCopy bool
	SizeBytes        *int64 `json:",omitempty"` // Shared by the volume. Nil inherits, zero removes the limit.
}

// Pin the volume and its sidecars to the same directory even if the host
// changes working directory. A new volume may have a symlinked parent.
func volumePath(dir string) (string, error) {
	if dir == "" {
		return "", errors.New("missing volume directory")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	for p := abs; ; p = filepath.Dir(p) {
		resolved, err := filepath.EvalSymlinks(p)
		if err == nil {
			return filepath.Join(resolved, abs[len(p):]), nil
		}
		if !errors.Is(err, os.ErrNotExist) || filepath.Dir(p) == p {
			return "", err
		}
	}
}

// Resolve aliases before the first mount seeds a new volume.
func mountVolumes(fs *vfs.FS, volumes []Volume) error {
	limits := make(map[string]*int64)
	dirs := make([]string, len(volumes))
	for i, v := range volumes {
		dir, err := volumePath(v.Dir)
		if err != nil {
			return err
		}
		dirs[i] = dir
		if v.SizeBytes == nil {
			continue
		}
		if prev := limits[dir]; prev != nil && *prev != *v.SizeBytes {
			return fmt.Errorf("conflicting sizes for volume %q", v.Dir)
		}
		limits[dir] = v.SizeBytes
	}
	for i, v := range volumes {
		dir := dirs[i]
		if err := fs.MountVolumeWithSize(dir, v.GuestPath, v.ReadOnly, v.NoCopy, limits[dir]); err != nil {
			return err
		}
		delete(limits, dir)
	}
	return nil
}

type Device interface {
	Register(*device.Bus) error
	Close() error
}

// Image provides a fresh root archive for each VM and its initial command.
// The caller owns the image and may close it once Open returns.
type Image interface {
	RootFS() io.Reader
	Entrypoint(args ...string) Command
}

type Config struct {
	// Platform selects linux/amd64 or linux/arm64. An image or snapshot
	// supplies its own platform. Bare filesystems default to HostPlatform.
	Platform string
	// Choose one source: Image, a tar or tar.gz RootFS, or a snapshot.
	Image  Image
	RootFS io.Reader
	// JITCacheDir enables cross-VM profiling for single-CPU amd64 guests
	// and arm64 guests on amd64 hosts. It stores guest code pages and
	// execution feedback, never host machine code.
	JITCacheDir string
	Restore     *snapshot.Image
	Hostname    string // Defaults to the restored hostname or "podkit".
	MemoryMiB   int
	// ResidentMemoryBytes limits distinct resident guest pages and in-memory files across the VM. Zero disables this additional limit.
	ResidentMemoryBytes int64
	CPUs                int // Zero selects runtime.GOMAXPROCS(0).
	Interpret           bool
	Trace               io.Writer
	DataFile, DataDir   string
	// RootFSSizeBytes limits the writable layer in 4 KiB pages. Nil inherits
	// the stored limit and zero removes it.
	RootFSSizeBytes *int64
	Mounts          []Mount
	Volumes         []Volume
	Network         *network.Config
	Commands        map[string]hostcmd.Handler
	// Open takes ownership of Devices on success. Disks remain caller-owned.
	Devices []Device
	Disks   []disk.Device
}
type Command = linux.Command
type Process = linux.Process
type PublishedPort = linux.PublishedPort
type Exit = linux.Exit
type Stats = linux.Stats
type Usage = linux.Usage

// ErrMemoryLimit marks a refusal caused by the VM-wide resident memory quota.
var ErrMemoryLimit = linux.ErrMemoryLimit

// Usage returns a consistent sample of CPU time, live tasks and resident pages.
func (v *VM) Usage() Usage { return v.k.Usage() }

type Session = linux.Session
type Result struct {
	Exit
	Stdout, Stderr []byte
}
type VM struct {
	k       *linux.Kernel
	image   Image
	SHM     *shm.Device
	Files   *Files
	devices []Device
	once    sync.Once
	err     error
}

func deviceNames(devices []Device) ([]string, error) {
	names := make([]string, len(devices))
	for i, d := range devices {
		names[i] = fmt.Sprintf("%T", d)
		if sd, ok := d.(interface{ SnapshotKey() (string, error) }); ok {
			key, err := sd.SnapshotKey()
			if err != nil {
				return nil, err
			}
			names[i] += "/" + key
		}
	}
	return names, nil
}
func Open(ctx context.Context, c Config) (vm *VM, err error) {
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if c.Platform != "" {
		c.Platform, err = ResolvePlatform(c.Platform)
		if err != nil {
			return nil, err
		}
	}
	if c.Image != nil {
		if c.RootFS != nil || c.Restore != nil {
			return nil, errors.New("choose only one of Image, RootFS or Restore")
		}
		if src, ok := c.Image.(interface{ Platform() string }); ok {
			c.Platform, err = boundPlatform(c.Platform, src.Platform())
			if err != nil {
				return nil, err
			}
		}
		c.RootFS = c.Image.RootFS()
	}
	var fs *vfs.FS
	var img *linux.Machine
	if c.Restore != nil {
		keys, e := deviceNames(c.Devices)
		if e != nil {
			return nil, e
		}
		img, err = linux.ReadImage(c.Restore, c.Disks, keys)
		if err != nil {
			return nil, err
		}
		c.Platform, err = boundPlatform(c.Platform, img.Platform)
		if err != nil {
			return nil, err
		}
		if c.CPUs != 0 && c.CPUs != img.CPUs || c.MemoryMiB != 0 && c.MemoryMiB != img.MemoryMiB {
			return nil, errors.New("snapshot CPU or memory configuration mismatch")
		}
		c.CPUs, c.MemoryMiB = img.CPUs, img.MemoryMiB
		if c.Hostname == "" {
			c.Hostname = img.Hostname
		}
		fs, err = vfs.Restore(img.FS)
	} else {
		if c.RootFS == nil {
			return nil, errors.New("missing root filesystem")
		}
		if c.Platform == "" {
			c.Platform = HostPlatform()
		}
		if c.JITCacheDir != "" && !c.Interpret {
			finish := linux.PrepareJIT(c.JITCacheDir, c.Platform, c.CPUs)
			defer func() {
				if vm == nil {
					finish(nil)
				} else {
					finish(vm.k)
				}
			}()
		}
		fs, err = vfs.Load(c.RootFS)
	}
	if err != nil {
		return nil, fmt.Errorf("root filesystem: %w", err)
	}
	v := &VM{devices: c.Devices, image: c.Image}
	defer func() {
		if err != nil {
			fs.AbortOpen()
			if v.SHM != nil {
				v.SHM.Close()
			}
			if v.k == nil {
				fs.Close()
			} else {
				v.k.Close()
			}
		}
	}()
	if err = fs.OpenDisk(ctx, c.DataFile, c.DataDir, c.Platform, c.ResidentMemoryBytes > 0 && c.Restore == nil); err != nil {
		return nil, err
	}
	if err = fs.SetRootFSSize(c.RootFSSizeBytes); err != nil {
		return nil, err
	}
	if err = mountVolumes(fs, c.Volumes); err != nil {
		return nil, err
	}
	for _, m := range c.Mounts {
		if err = fs.MountWithSize(m.HostPath, m.GuestPath, m.ReadOnly, m.SizeBytes); err != nil {
			return nil, err
		}
	}
	bus := device.New(fs)
	for _, dev := range c.Devices {
		if err = dev.Register(bus); err != nil {
			return nil, err
		}
	}
	v.k, err = linux.New(ctx, fs, linux.Options{
		Platform: c.Platform, Hostname: c.Hostname, MemoryMiB: c.MemoryMiB, ResidentMemoryBytes: c.ResidentMemoryBytes, CPUs: c.CPUs, Interpret: c.Interpret, Trace: c.Trace,
		Commands: c.Commands, Devices: bus, Disks: c.Disks, Network: c.Network,
	})
	if err != nil {
		return nil, err
	}
	v.SHM = shm.NewSynchronized(fs, v.k.MemoryLock())
	v.Files = &Files{access: v.k.MemoryLock(), fs: fs, checkMove: v.k.CheckMoveSource}
	if img != nil {
		if err = v.SHM.Restore(img.Shared); err != nil {
			return nil, err
		}
		if err = v.k.Restore(img); err != nil {
			return nil, err
		}
	}
	return v, nil
}

// Entrypoint returns a fresh command with optional arguments replacing the
// image's Cmd. An external root archive or snapshot has no image command.
func (v *VM) Entrypoint(args ...string) Command {
	if v.image == nil {
		return Command{}
	}
	return v.image.Entrypoint(args...)
}

func (v *VM) Spawn(ctx context.Context, c Command) (*Process, error) { return v.k.Spawn(ctx, c) }
func (v *VM) Exec(ctx context.Context, c Command, stdin []byte) (Result, error) {
	p, err := v.Spawn(ctx, c)
	if err != nil {
		return Result{}, err
	}
	if len(stdin) != 0 {
		if _, err = p.Stdin.Write(stdin); err != nil {
			p.Close()
			return Result{}, err
		}
	}
	p.Stdin.Close()
	end, err := p.Wait()
	stdout, stderr := p.Output()
	return Result{end, stdout, stderr}, err
}
func (v *VM) Stats() Stats        { return v.k.Stats() }
func (v *VM) Sessions() []Session { return v.k.Sessions() }
func (v *VM) Attach(ctx context.Context, id string, cols, rows uint16, replay bool) (*Process, error) {
	return v.k.Attach(ctx, id, cols, rows, replay)
}
func (v *VM) SetCommands(ctx context.Context, cmds map[string]hostcmd.Handler) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return v.k.SetCommands(cmds)
}
func (v *VM) Mount(ctx context.Context, m Mount) error {
	return v.Files.do(ctx, "mount", m.GuestPath, func(fs *vfs.FS) error {
		return fs.MountWithSize(m.HostPath, m.GuestPath, m.ReadOnly, m.SizeBytes)
	})
}
func (v *VM) Unmount(ctx context.Context, path string) error {
	return v.Files.do(ctx, "unmount", path, func(fs *vfs.FS) error {
		return fs.Unmount(path)
	})
}
func (v *VM) DialVsock(ctx context.Context, port uint32) (net.Conn, error) {
	return v.k.DialVsock(ctx, port)
}
func (v *VM) ListenVsock(port uint32) (net.Listener, error) { return v.k.ListenVsock(port) }
func (v *VM) DialGuest(ctx context.Context, port uint16) (net.Conn, error) {
	return v.k.DialGuest(ctx, port)
}

// Publish forwards a host tcp or udp address to the guest loopback port.
// Use port 0 on the host to choose an available port, then call Addr.
func (v *VM) Publish(network, hostAddr string, guestPort uint16) (*PublishedPort, error) {
	return v.k.Publish(network, hostAddr, guestPort)
}
func (v *VM) HTTPTransport() *http.Transport { return v.k.HTTPTransport() }
func (v *VM) Snapshot(ctx context.Context) (*snapshot.Image, error) {
	return v.k.Snapshot(ctx, v.SHM, func() ([]string, error) { return deviceNames(v.devices) })
}
func (v *VM) Sync(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	lock := v.k.MemoryLock()
	lock.Lock()
	defer lock.Unlock()
	for _, d := range v.k.Disks {
		if err := d.Sync(); err != nil {
			return err
		}
	}
	return v.k.FS.Sync()
}
func (v *VM) Close() error {
	v.once.Do(func() {
		v.Files.close()
		v.err = errors.Join(v.k.Close(), v.SHM.Close())
		for _, d := range v.devices {
			v.err = errors.Join(v.err, d.Close())
		}
	})
	return v.err
}
