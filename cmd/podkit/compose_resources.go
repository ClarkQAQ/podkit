package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"

	"github.com/ClarkQAQ/podkit/internal/compose"
	"github.com/ClarkQAQ/podkit/network/local"
	"github.com/ClarkQAQ/podkit/oci"
	"github.com/compose-spec/compose-go/v2/types"
)

// Only project-created resources are recorded. External resources must
// survive a down even if the Compose file has since changed.
type composeState struct {
	Services map[string]composeBinding `json:"services"`
	Networks map[string]netip.Prefix   `json:"networks"`
	Volumes  map[string]bool           `json:"volumes"`
}

type composeBinding struct {
	Name       string `json:"name"`
	ConfigHash string `json:"config_hash"`
	Digest     string `json:"digest"`
}

func (c *composeCLI) loadState() error {
	c.state = composeState{map[string]composeBinding{}, map[string]netip.Prefix{}, map[string]bool{}}
	raw, err := os.ReadFile(filepath.Join(c.dir, "state.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, &c.state)
}

func (c *composeCLI) saveState() error {
	return writeJSON(filepath.Join(c.dir, "state.json"), c.state)
}

func (c *composeCLI) existing(service string) (oci.ContainerInfo, launchConfig, error) {
	name := c.state.Services[service].Name
	if name == "" {
		name = compose.Container(c.Name, c.Services[service])
	}
	info, err := oci.InspectContainer(c.home, name)
	if errors.Is(err, os.ErrNotExist) {
		return oci.ContainerInfo{}, launchConfig{}, nil
	}
	if err != nil {
		return info, launchConfig{}, err
	}
	cfg, err := readLaunch(info.Dir)
	if err == nil && (cfg.Project != c.Name || cfg.Service != service) {
		return oci.ContainerInfo{}, launchConfig{}, fmt.Errorf("container %q does not belong to project %q service %q", name, c.Name, service)
	}
	return info, cfg, err
}

func (c *composeCLI) ensureNetwork(n types.NetworkConfig) error {
	prefix, err := compose.Subnet(n)
	if err != nil {
		return err
	}
	info, err := local.Inspect(c.home, n.Name)
	if n.External {
		return err
	}
	if errors.Is(err, local.ErrNetworkNotFound) {
		info, err = local.CreateSubnet(c.home, n.Name, prefix)
		if err != nil {
			return err
		}
		c.state.Networks[n.Name] = info.Subnet
		return c.saveState()
	}
	if err != nil {
		return err
	}
	if c.state.Networks[n.Name] != info.Subnet {
		return fmt.Errorf("network %q exists outside project %s; declare it as external to use it", n.Name, c.Name)
	}
	if prefix.IsValid() && prefix != info.Subnet {
		return fmt.Errorf("network %q has subnet %s, expected %s", n.Name, info.Subnet, prefix)
	}
	return nil
}

func (c *composeCLI) resources(configs map[string]launchConfig) error {
	networks := map[string]bool{}
	volumes := map[string]bool{}
	for _, service := range c.order {
		if _, preparing := configs[service]; !preparing {
			continue
		}
		s := c.Services[service]
		for key := range s.Networks {
			networks[key] = true
		}
		for _, m := range s.Volumes {
			if m.Type == types.VolumeTypeVolume {
				volumes[m.Source] = true
				continue
			}
			if m.Bind != nil && m.Bind.CreateHostPath {
				if err := os.MkdirAll(m.Source, 0755); err != nil {
					return err
				}
			}
			stat, err := os.Stat(m.Source)
			if err != nil {
				return fmt.Errorf("service %s: %w", service, err)
			}
			if !stat.IsDir() {
				return fmt.Errorf("service %s: bind mount source %s is not a directory", service, m.Source)
			}
		}
	}
	keys := slices.Sorted(maps.Keys(networks))
	// Honor explicit subnets before assigning addresses to other networks.
	slices.SortStableFunc(keys, func(a, b string) int { return len(c.Networks[b].Ipam.Config) - len(c.Networks[a].Ipam.Config) })
	for _, key := range keys {
		if err := c.ensureNetwork(c.Networks[key]); err != nil {
			return err
		}
	}
	taken := map[netip.Addr]string{}
	reserved := map[string][]netip.Addr{}
	for _, service := range c.order {
		for _, a := range configs[service].Networks {
			if !a.IPAddress.IsValid() {
				continue
			}
			if other := taken[a.IPAddress]; other != "" {
				return fmt.Errorf("services %s and %s use the same IP %s", service, other, a.IPAddress)
			}
			taken[a.IPAddress] = service
			reserved[a.Name] = append(reserved[a.Name], a.IPAddress)
			owner := c.state.Services[service].Name
			if owner == "" {
				owner = compose.Container(c.Name, c.Services[service])
			}
			if err := local.CheckContainerAddress(c.home, a.Name, owner, a.IPAddress); err != nil {
				return fmt.Errorf("service %s: %w", service, err)
			}
		}
	}
	// An automatically assigned address must not preempt a static IP of a
	// service scheduled later, even if it wasn't selected by this invocation.
	for key, s := range c.Services {
		if _, selected := configs[key]; selected {
			continue
		}
		for k, n := range s.Networks {
			if n == nil || !networks[k] {
				continue
			}
			if addr, err := netip.ParseAddr(n.Ipv4Address); err == nil {
				name := c.Networks[k].Name
				reserved[name] = append(reserved[name], addr)
			}
		}
	}
	for _, cfg := range configs {
		for i, a := range cfg.Networks {
			if !a.IPAddress.IsValid() {
				cfg.Networks[i].Reserved = reserved[a.Name]
			}
		}
	}
	for _, key := range slices.Sorted(maps.Keys(volumes)) {
		v := c.Volumes[key]
		if err := createVolume(c.home, v.Name, c.Name, bool(v.External)); err != nil {
			return err
		}
		if !bool(v.External) && !c.state.Volumes[v.Name] {
			c.state.Volumes[v.Name] = true
			if err := c.saveState(); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *composeCLI) downResources() error {
	var result error
	for _, name := range slices.Sorted(maps.Keys(c.state.Networks)) {
		info, err := local.Inspect(c.home, name)
		if err == nil && info.Subnet == c.state.Networks[name] {
			err = local.Remove(c.home, name)
		}
		if err != nil && !errors.Is(err, local.ErrNetworkNotFound) {
			result = errors.Join(result, err)
			continue
		}
		delete(c.state.Networks, name)
	}
	if c.volumes {
		for _, name := range slices.Sorted(maps.Keys(c.state.Volumes)) {
			if err := removeVolume(c.home, name, c.Name); err != nil {
				result = errors.Join(result, err)
				continue
			}
			delete(c.state.Volumes, name)
		}
	}
	return errors.Join(result, c.saveState())
}
