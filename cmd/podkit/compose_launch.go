package main

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/internal/compose"
	"github.com/ClarkQAQ/podkit/network/local"
	"github.com/compose-spec/compose-go/v2/types"
	v1 "github.com/google/go-containerregistry/pkg/v1"
)

func composeHealth(base *v1.HealthConfig, h *types.HealthCheckConfig) (*v1.HealthConfig, error) {
	if h == nil {
		return base, nil
	}
	if h.Disable {
		return &v1.HealthConfig{Test: []string{"NONE"}}, nil
	}
	var out v1.HealthConfig
	if base != nil {
		out = *base
	}
	if len(h.Test) > 0 {
		out.Test = h.Test
	}
	if h.Interval != nil {
		out.Interval = time.Duration(*h.Interval)
	}
	if h.Timeout != nil {
		out.Timeout = time.Duration(*h.Timeout)
	}
	if h.StartPeriod != nil {
		out.StartPeriod = time.Duration(*h.StartPeriod)
	}
	if h.Retries != nil {
		out.Retries = int(*h.Retries)
	}
	if len(out.Test) > 0 && out.Test[0] != "NONE" {
		if _, err := probeCommand(podkit.Command{}, out.Test); err != nil {
			return nil, err
		}
	}
	return &out, nil
}

func (c *composeCLI) launch(s types.ServiceConfig, img composeImage) (launchConfig, error) {
	cfg := launchConfig{
		Project: c.Name, Service: s.Name, Detached: true, Interactive: s.StdinOpen, TTY: &s.Tty,
		Entrypoint: s.Entrypoint, Args: s.Command, Hostname: s.Hostname, User: s.User, Dir: s.WorkingDir,
		Env: s.Environment.ToMapping(),
	}
	if s.Entrypoint != nil && s.Command == nil {
		cfg.Args = []string{}
	}
	health, err := composeHealth(img.health, s.HealthCheck)
	if err != nil {
		return cfg, err
	}
	cfg.Healthcheck = health
	if s.HealthCheck != nil && s.HealthCheck.StartInterval != nil {
		cfg.HealthStartInterval = time.Duration(*s.HealthCheck.StartInterval)
	}
	cpus, memory := s.CPUS, s.MemLimit
	if s.Deploy != nil && s.Deploy.Resources.Limits != nil {
		l := s.Deploy.Resources.Limits
		cpus = cmp.Or(cpus, l.NanoCPUs.Value())
		memory = cmp.Or(memory, l.MemoryBytes)
	}
	cfg.CPUs = int(math.Ceil(float64(cpus)))
	cfg.MemoryMiB = int(math.Ceil(float64(memory) / (1 << 20)))
	for _, cap := range s.CapAdd {
		if err := cfg.addCapability(cap); err != nil {
			return cfg, err
		}
	}
	for _, port := range s.Ports {
		host := cmp.Or(port.Published, "0")
		if port.HostIP != "" {
			host = net.JoinHostPort(port.HostIP, host)
		}
		spec := fmt.Sprintf("%s:%d/%s", host, port.Target, cmp.Or(port.Protocol, "tcp"))
		if _, err := parsePort(spec); err != nil {
			return cfg, err
		}
		cfg.Ports = append(cfg.Ports, spec)
	}
	for _, m := range s.Volumes {
		if m.Type == types.VolumeTypeBind {
			cfg.Mounts = append(cfg.Mounts, podkit.Mount{HostPath: m.Source, GuestPath: m.Target, ReadOnly: m.ReadOnly})
		} else {
			cfg.Volumes = append(cfg.Volumes, volumeMount{Name: c.Volumes[m.Source].Name, Target: m.Target, ReadOnly: m.ReadOnly, NoCopy: m.Volume != nil && m.Volume.NoCopy})
		}
	}
	cfg.Network = s.NetworkMode
	if cfg.Network == "none" {
		cfg.Network = "off"
	}
	keys := s.NetworksByPriority()
	gatewayPriority := func(key string) int {
		if n := s.Networks[key]; n != nil {
			return n.GatewayPriority
		}
		return 0
	}
	slices.SortStableFunc(keys, func(a, b string) int { return cmp.Compare(gatewayPriority(b), gatewayPriority(a)) })
	for _, key := range keys {
		a := local.Attachment{Name: c.Networks[key].Name}
		n := s.Networks[key]
		aliases := []string{}
		if n.ServiceNameAliasEnabled() {
			aliases = append(aliases, s.Name)
		}
		if n != nil {
			aliases = append(aliases, n.Aliases...)
			if n.Ipv4Address != "" {
				addr, err := netip.ParseAddr(n.Ipv4Address)
				if err != nil || !addr.Is4() {
					return cfg, fmt.Errorf("invalid IPv4 address %q", n.Ipv4Address)
				}
				a.IPAddress = addr
			}
		}
		seen := map[string]bool{strings.ToLower(compose.Container(c.Name, s)): true}
		for _, alias := range aliases {
			key := strings.ToLower(alias)
			if !seen[key] {
				seen[key] = true
				a.Aliases = append(a.Aliases, alias)
			}
		}
		cfg.Networks = append(cfg.Networks, a)
	}
	if len(cfg.Networks) > 0 {
		cfg.Network = cfg.Networks[0].Name
	}
	// Hash declared launch settings only. The worker adds dynamic IPs and
	// runtime ports later, and the image digest is checked independently.
	raw, err := json.Marshal(struct {
		Config          launchConfig
		Image, Platform string
		Labels          types.Labels
	}{cfg, img.ref, img.platform, s.Labels})
	if err != nil {
		return cfg, err
	}
	cfg.ConfigHash = fmt.Sprintf("%x", sha256.Sum256(raw))
	cfg.ImageDigest = img.digest
	// Size changes restart the same disk and must not trigger recreation.
	cfg.StorageSizes, err = compose.StorageSizes(c.Project, s)
	if err == nil {
		err = cfg.StorageSizes.resolve(cfg)
	}
	return cfg, err
}
