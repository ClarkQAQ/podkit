package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"strings"

	"github.com/ClarkQAQ/podkit/internal/build"
	"github.com/ClarkQAQ/podkit/internal/compose"
	"github.com/ClarkQAQ/podkit/oci"
	"github.com/compose-spec/compose-go/v2/types"
	v1 "github.com/google/go-containerregistry/pkg/v1"
)

type composeImage struct {
	ref, platform, digest string
	health                *v1.HealthConfig
}

func (c *composeCLI) images(ctx context.Context) (map[string]composeImage, error) {
	if err := compose.Validate(c.Project, c.order); err != nil {
		return nil, err
	}
	images := make(map[string]composeImage)
	for _, service := range c.order {
		s := c.Services[service]
		if c.action == "build" && s.Build == nil || c.action == "pull" && s.Image == "" {
			continue
		}
		ref := compose.Image(c.Name, s)
		img, err := c.resolveImage(ctx, s, ref)
		if err != nil {
			return nil, fmt.Errorf("service %s: %w", service, err)
		}
		images[service] = composeImage{ref, img.Platform(), img.Digest(), img.Config().Healthcheck}
		if c.action != "up" {
			fmt.Printf("%s %s\n", ref, img.Digest())
		}
		if err := img.Close(); err != nil {
			return nil, err
		}
	}
	return images, nil
}

func (c *composeCLI) resolveImage(ctx context.Context, s types.ServiceConfig, ref string) (*oci.Image, error) {
	b := s.Build
	platform := s.Platform
	if b != nil && len(b.Platforms) == 1 {
		platform = cmp.Or(platform, b.Platforms[0])
	}
	force := c.build || c.action == "build" || (s.PullPolicy == "build" && !c.noBuild)
	if c.action == "pull" || b == nil || !force {
		policy := oci.PullMissing
		switch {
		case c.action == "pull" || s.PullPolicy == "always" && s.Image != "":
			policy = oci.PullAlways
		case b != nil || s.PullPolicy == "never":
			policy = oci.PullNever
		}
		progress := pullOutput{out: os.Stderr, tty: progressTTY()}
		img, err := oci.Pull(ctx, ref, oci.Options{Home: c.home, Platform: platform, Pull: policy, Progress: progress.show})
		progress.finish()
		if b == nil || c.action == "pull" || c.noBuild || !errors.Is(err, os.ErrNotExist) {
			return img, err
		}
	}
	args := maps.Clone(b.Args)
	if args == nil {
		args = types.MappingWithEquals{}
	}
	for _, arg := range c.buildArgs {
		if arg == "" || strings.HasPrefix(arg, "=") {
			return nil, errors.New("expected --build-arg KEY[=VALUE]")
		}
	}
	args.OverrideBy(types.NewMappingWithEquals(c.buildArgs)).Resolve(func(key string) (string, bool) {
		value, ok := c.Environment[key]
		return value, ok
	})
	progress := pullOutput{out: os.Stderr, tty: progressTTY()}
	defer progress.finish()
	return build.Build(ctx, build.Options{Progress: progress.show,
		Home: c.home, Platform: platform, Context: b.Context, Dockerfile: compose.Dockerfile(b),
		Tags: append([]string{ref}, b.Tags...), Target: b.Target, Args: args.ToMapping(),
		Pull: c.pull || b.Pull, NoCache: c.noCache || b.NoCache, Output: os.Stderr,
	})
}
