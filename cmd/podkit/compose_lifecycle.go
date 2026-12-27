package main

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"os"
	"path"
	"path/filepath"
	"slices"
	"time"

	"github.com/ClarkQAQ/podkit/internal/compose"
	"github.com/ClarkQAQ/podkit/oci"
	"github.com/compose-spec/compose-go/v2/types"
)

func (c *composeCLI) stopTimeout(name string) int {
	if c.timeout >= 0 {
		return c.timeout
	}
	if grace := c.Services[name].StopGracePeriod; grace != nil {
		return int(math.Ceil(time.Duration(*grace).Seconds()))
	}
	return 10
}

func (c *composeCLI) up(ctx context.Context) (map[string]string, error) {
	images, err := c.images(ctx)
	if err != nil {
		return nil, err
	}
	configs := make(map[string]launchConfig)
	for _, key := range c.order {
		s := c.Services[key]
		current, _, err := c.existing(key)
		if err != nil {
			return nil, err
		}
		if current.Name != "" && c.noRecreate {
			continue
		}
		cfg, err := c.launch(s, images[key])
		if err != nil {
			return nil, fmt.Errorf("service %s: %w", key, err)
		}
		configs[key] = cfg
		name := compose.Container(c.Name, s)
		if current.Name != name && c.state.Services[key].Name != "" {
			if _, err := oci.ContainerStatus(c.home, name); !errors.Is(err, os.ErrNotExist) {
				if err == nil {
					err = fmt.Errorf("container %q already exists", name)
				}
				return nil, err
			}
		}
	}
	if err := c.resources(configs); err != nil {
		return nil, err
	}
	// Nothing above may stop an existing container. Resolve every image,
	// including all builds, before applying the first service update.
	sessions := make(map[string]string)
	for _, key := range c.order {
		if err := c.waitDependencies(ctx, key); err != nil {
			return sessions, err
		}
		if err := c.apply(ctx, key, images[key], configs[key]); err != nil {
			return sessions, fmt.Errorf("service %s: %w", key, err)
		}
		if !c.detach {
			if info, _, err := c.existing(key); err == nil {
				if s, err := readSession(info.Dir); err == nil {
					sessions[key] = s.ID
				}
			}
		}
	}
	return sessions, nil
}

func (c *composeCLI) apply(ctx context.Context, key string, img composeImage, cfg launchConfig) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	current, old, err := c.existing(key)
	if err != nil {
		return err
	}
	name := compose.Container(c.Name, c.Services[key])
	force := c.force && (len(c.selected) == 0 || slices.Contains(c.selected, key))
	changed := old.ConfigHash != cfg.ConfigHash || current.Digest != img.digest || current.Name != name
	recreate := current.Name != "" && !c.noRecreate && (force || changed)
	resize := !c.noRecreate && !maps.Equal(old.StorageSizes, cfg.StorageSizes)
	if current.Running && (recreate || resize) {
		if err := stopContainer(current, c.stopTimeout(key)); err != nil {
			return err
		}
		current.Running = false
	}
	if recreate {
		if err := oci.RemoveContainer(c.home, current.Name); err != nil {
			return err
		}
		delete(c.state.Services, key)
		if err := c.saveState(); err != nil {
			return err
		}
		current = oci.ContainerInfo{}
	}
	if current.Name == "" {
		if cfg.Service == "" {
			return fmt.Errorf("container %q removed during up", name)
		}
		if err := startDetached(ctx, c.home, name, img.ref, img.platform, cfg); err != nil {
			return err
		}
	} else {
		if resize {
			old.StorageSizes = cfg.StorageSizes
		}
		name, cfg = current.Name, old
		if !current.Running {
			if err := startDetached(ctx, c.home, name, "", "", cfg); err != nil {
				return err
			}
		}
	}
	c.state.Services[key] = composeBinding{name, cfg.ConfigHash, cfg.ImageDigest}
	fmt.Fprintln(os.Stderr, name)
	return c.saveState()
}

func (c *composeCLI) waitDependencies(ctx context.Context, key string) error {
	deps := c.Services[key].DependsOn
	for _, dep := range slices.Sorted(maps.Keys(deps)) {
		rule := deps[dep]
		if rule.Condition == "" || rule.Condition == types.ServiceConditionStarted || !slices.Contains(c.order, dep) {
			continue
		}
		if err := c.wait(ctx, dep, rule.Condition); err != nil {
			if rule.Required || ctx.Err() != nil {
				return fmt.Errorf("service %s depends on %s: %w", key, dep, err)
			}
			fmt.Fprintf(os.Stderr, "optional dependency %s: %v\n", dep, err)
		}
	}
	return ctx.Err()
}

func (c *composeCLI) wait(ctx context.Context, dep, condition string) error {
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		info, _, err := c.existing(dep)
		if err != nil {
			return err
		}
		if info.Name == "" {
			return errors.New("dependency has not been created")
		}
		status, err := readStatus(info.Dir)
		if err != nil {
			return err
		}
		switch condition {
		case types.ServiceConditionHealthy:
			if !info.Running || status.ExitCode != nil {
				return errors.New("exited before becoming healthy")
			}
			switch status.Health {
			case "healthy":
				return nil
			case "starting":
			case "unhealthy":
				return errors.New("health check failed")
			default:
				return errors.New("no health check configured")
			}
		case types.ServiceConditionCompletedSuccessfully:
			if status.ExitCode != nil {
				if *status.ExitCode != 0 {
					return fmt.Errorf("exited with status %d", *status.ExitCode)
				}
				return nil
			}
			if !info.Running {
				return errors.New("stopped without an exit status")
			}
		default:
			return fmt.Errorf("unsupported condition %q", condition)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

// Start and restart reuse the saved mounts. A new size must apply to the
// same source, even when the new configuration reuses its guest path.
func (c *composeCLI) checkStorageSources(s types.ServiceConfig, sizes storageSizes, saved launchConfig) error {
	// Include aliases from the saved mounts. A changed source can itself
	// cause a size conflict, so report the source mismatch first.
	resolveErr := sizes.resolve(saved)
	binds, volumes := map[string]string{}, map[string]string{}
	for _, m := range saved.Mounts {
		binds[path.Clean(m.GuestPath)] = filepath.Clean(m.HostPath)
	}
	for _, v := range saved.Volumes {
		volumes[path.Clean(v.Target)] = v.Name
	}
	for _, m := range s.Volumes {
		target := path.Clean(m.Target)
		if _, ok := sizes[target]; !ok {
			continue
		}
		switch m.Type {
		case types.VolumeTypeBind:
			if binds[target] == filepath.Clean(m.Source) {
				continue
			}
		case types.VolumeTypeVolume:
			if name, ok := volumes[target]; ok && name == c.Volumes[m.Source].Name {
				continue
			}
		}
		return fmt.Errorf("mount source changed at %s", target)
	}
	return resolveErr
}

func (c *composeCLI) lifecycle(ctx context.Context) error {
	sizes := map[string]storageSizes{}
	if c.action == "start" || c.action == "restart" {
		for _, key := range c.order {
			limits, err := compose.StorageSizes(c.Project, c.Services[key])
			if err != nil {
				return fmt.Errorf("service %s: %w", key, err)
			}
			info, saved, err := c.existing(key)
			if err != nil {
				return err
			}
			if info.Name == "" {
				return fmt.Errorf("service %s has no container, use compose up", key)
			}
			sizes[key] = limits
			if len(limits) == 0 {
				continue
			}
			if err := c.checkStorageSources(c.Services[key], limits, saved); err != nil {
				return fmt.Errorf("service %s: %w, use compose up", key, err)
			}
		}
	}
	if c.action != "start" {
		for _, key := range slices.Backward(c.order) {
			if err := ctx.Err(); err != nil {
				return err
			}
			info, _, err := c.existing(key)
			if err != nil {
				return err
			}
			if info.Running {
				if err := stopContainer(info, c.stopTimeout(key)); err != nil {
					return err
				}
			}
			if c.action == "down" {
				if info.Name != "" {
					if err := oci.RemoveContainer(c.home, info.Name); err != nil {
						return err
					}
				}
				delete(c.state.Services, key)
				if err := c.saveState(); err != nil {
					return err
				}
			}
			if c.action != "restart" && info.Name != "" {
				fmt.Fprintln(os.Stderr, info.Name)
			}
		}
	}
	switch c.action {
	case "down":
		return c.downResources()
	case "start", "restart":
		for _, key := range c.order {
			info, _, err := c.existing(key)
			if err != nil {
				return err
			}
			if info.Name == "" {
				return fmt.Errorf("service %s has no container, use compose up", key)
			}
			if info.Running {
				continue
			}
			if err := c.waitDependencies(ctx, key); err != nil {
				return err
			}
			settings := launchConfig{StorageSizes: sizes[key]}
			if err := startDetached(ctx, c.home, info.Name, "", "", settings); err != nil {
				return err
			}
			fmt.Fprintln(os.Stderr, info.Name)
		}
	}
	return nil
}

func (c *composeCLI) stopAttached(sessions map[string]string) error {
	var result error
	for _, key := range slices.Backward(c.order) {
		id := sessions[key]
		if id == "" {
			continue
		}
		info, _, err := c.existing(key)
		if err != nil {
			result = errors.Join(result, err)
			continue
		}
		if info.Running {
			if s, err := readSession(info.Dir); err == nil && s.ID == id {
				result = errors.Join(result, stopContainer(info, c.stopTimeout(key)))
			}
		}
	}
	return result
}
