// Package oci pulls, stores and runs Linux images in PodKit.
package oci

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/internal/linux"
	"github.com/ClarkQAQ/podkit/storage"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
)

type PullPolicy string

const (
	PullMissing PullPolicy = "missing"
	PullAlways  PullPolicy = "always"
	PullNever   PullPolicy = "never"
)

// Validate checks the policy before any change to a running container.
func (p PullPolicy) Validate() error {
	switch p {
	case "", PullMissing, PullAlways, PullNever:
		return nil
	default:
		return fmt.Errorf("unknown pull policy %q", p)
	}
}

type Options struct {
	// InitContainer may write initial metadata to a new container's staging
	// directory before its image binding becomes visible. It runs under the store lock.
	InitContainer func(dir string) error
	PinnedDigest  string         // Bind a new named container to an already resolved image.
	Entrypoint    []string       // A non-nil override replaces the image entrypoint.
	ClearCmd      bool           // Suppress the image Cmd even when Args is empty.
	Platform      string         // linux/arm64 or linux/amd64. Single-platform images and existing containers supply their own platform.
	Home          storage.Home   // Defaults to ~/.podkit for managed images and containers.
	Name          string         // Reuse the named container's image digest and writable disk.
	Pull          PullPolicy     // Zero means PullMissing.
	Args          []string       // Replace Cmd, preserving Entrypoint.
	Progress      func(Progress) // Optional. Called serially during a pull. Local cache hits are silent.
}

// Open prepares the VM and its initial command. The caller can publish ports
// and adjust the command before calling Spawn or Exec, and owns the VM.
// An empty ref with Name opens an existing container without creating one.
func Open(ctx context.Context, ref string, opts Options, cfg podkit.Config) (*podkit.VM, podkit.Command, error) {
	var cmd podkit.Command
	if err := ctx.Err(); err != nil {
		return nil, cmd, err
	}
	if cfg.RootFS != nil || cfg.Restore != nil || cfg.Image != nil {
		return nil, cmd, errors.New("OCI reference conflicts with Image, RootFS or Restore")
	}
	if cfg.DataFile != "" && cfg.DataDir != "" || opts.Name != "" && (cfg.DataFile != "" || cfg.DataDir != "") {
		return nil, cmd, errors.New("choose only one of name, data or data-dir")
	}
	if opts.Name != "" {
		if err := validateName(opts.Name); err != nil {
			return nil, cmd, err
		}
		if cfg.Hostname == "" {
			cfg.Hostname = opts.Name
			if len(cfg.Hostname) > linux.UTSNameLen {
				cfg.Hostname = strings.ToValidUTF8(cfg.Hostname[:linux.UTSNameLen], "")
			}
		}
	}
	if err := linux.ValidateHostname(cfg.Hostname); err != nil {
		return nil, cmd, err
	}
	if err := opts.Pull.Validate(); err != nil {
		return nil, cmd, err
	}
	var err error
	opts.Platform, err = requestedPlatform(opts.Platform, cfg.Platform)
	if err != nil {
		return nil, cmd, err
	}
	home, err := opts.Home.Managed()
	if err != nil {
		return nil, cmd, err
	}
	var r name.Reference
	if ref != "" || opts.Name == "" {
		r, _, err = resolveName(home, ref)
		if err != nil {
			return nil, cmd, err
		}
	}
	cache := home.Path("oci")
	var img *image
	if opts.Name == "" {
		cfg.DataFile, err = opts.Home.Output(cfg.DataFile)
		if err != nil {
			return nil, cmd, err
		}
		cfg.DataDir = opts.Home.Path(cfg.DataDir)
		img, err = resolve(ctx, cache, r, opts)
	} else {
		cfg.DataDir = filepath.Join(string(home), "containers", opts.Name)
		img, err = namedImage(ctx, cache, cfg.DataDir, r, opts)
	}
	if err != nil {
		return nil, cmd, err
	}
	config := img.config
	if opts.Entrypoint != nil {
		config.Entrypoint = opts.Entrypoint
	}
	if opts.ClearCmd {
		config.Cmd = nil
	}
	cmd = command(config, opts.Args)
	if cmd.Path == "" {
		return nil, cmd, fmt.Errorf("oci %s: no command specified", img.digest)
	}
	root, err := openImage(img, nil)
	if err != nil {
		return nil, cmd, err
	}
	defer root.Close()
	cfg.Platform = img.platform
	cfg.Image = root
	if opts.Name == "" {
		vm, err := podkit.Open(ctx, cfg)
		return vm, cmd, err
	}
	// Keep remove/rename from replacing the binding before Persist has
	// acquired the writable disk. No registry requests under the lock.
	var vm *podkit.VM
	err = withStoreLock(cache, func() error {
		b, _, err := readBinding(cfg.DataDir)
		if err != nil {
			return err
		}
		if b.Digest != img.digest || b.Platform != img.platform {
			return errors.New("image binding changed during open")
		}
		vm, err = podkit.Open(ctx, cfg)
		return err
	})
	if err != nil {
		return nil, cmd, fmt.Errorf("container %q: %w", opts.Name, err)
	}
	return vm, cmd, err
}

func command(cfg v1.Config, args []string) podkit.Command {
	if len(args) == 0 {
		args = cfg.Cmd
	}
	argv := append(slices.Clone(cfg.Entrypoint), args...)
	cmd := podkit.Command{User: cfg.User, Dir: cfg.WorkingDir, Env: make(map[string]string, len(cfg.Env))}
	if len(argv) != 0 {
		cmd.Path, cmd.Args = argv[0], argv[1:]
	}
	for _, pair := range cfg.Env {
		key, value, _ := strings.Cut(pair, "=")
		cmd.Env[key] = value
	}
	return cmd
}

const bindingVersion = 1

type binding struct {
	Version   int    `json:"version"`
	Platform  string `json:"platform"`
	Reference string `json:"reference"`
	Digest    string `json:"digest"`
}

func namedImage(ctx context.Context, cache, dir string, ref name.Reference, opts Options) (*image, error) {
	meta := filepath.Join(dir, "image.json")
	if _, err := os.Stat(dir); ref != nil && errors.Is(err, os.ErrNotExist) {
		source := ref
		if opts.PinnedDigest != "" {
			pinned, err := name.NewDigest(ref.Context().Name() + "@" + opts.PinnedDigest)
			if err != nil {
				return nil, err
			}
			source = pinned
		}
		img, err := resolve(ctx, cache, source, opts)
		if err != nil {
			return nil, err
		}
		err = withStoreLock(cache, func() error {
			if _, err := cachedImage(cache, img.digest); err != nil {
				return err
			}
			return stageContainer(dir, binding{Version: bindingVersion, Reference: ref.Name(), Digest: img.digest, Platform: img.platform}, opts.InitContainer)
		})
		if err == nil {
			return img, nil
		}
		// Another process may have published its binding while we pulled.
		if _, statErr := os.Stat(meta); statErr != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	b, pinned, err := readBinding(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("container %s has no image binding", dir)
	}
	if err != nil {
		return nil, err
	}
	if opts.PinnedDigest != "" && opts.PinnedDigest != b.Digest {
		return nil, fmt.Errorf("container %q uses a different image digest", filepath.Base(dir))
	}
	if ref != nil && ref.Name() != b.Reference && ref.Name() != pinned.Name() {
		return nil, fmt.Errorf("container %q uses %s (%s). Choose a new name for %s", filepath.Base(dir), b.Reference, b.Digest, ref.Name())
	}
	if err := matchPlatform(opts.Platform, b.Platform); err != nil {
		return nil, fmt.Errorf("container %q: %w", filepath.Base(dir), err)
	}
	opts.Platform = b.Platform
	return resolve(ctx, cache, pinned, opts)
}

// Publish the whole directory once, before the VFS acquires its disk lock.
func createContainer(dir string, b binding) error {
	return stageContainer(dir, b, nil)
}

func stageContainer(dir string, b binding, init func(string) error) error {
	parent := filepath.Dir(dir)
	if err := os.MkdirAll(parent, 0755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(parent, ".new-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	data, err := json.Marshal(b)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmp, "image.json"), data, 0644); err != nil {
		return err
	}
	if init != nil {
		if err := init(tmp); err != nil {
			return err
		}
	}
	return os.Rename(tmp, dir)
}
