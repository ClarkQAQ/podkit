// Package build builds local Dockerfiles using PodKit's guest runtime.
package build

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/internal/vfs"
	"github.com/ClarkQAQ/podkit/oci"
	"github.com/ClarkQAQ/podkit/storage"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/moby/buildkit/frontend/dockerfile/instructions"
	"github.com/moby/buildkit/frontend/dockerfile/parser"
	"github.com/moby/buildkit/frontend/dockerfile/shell"
	"github.com/moby/patternmatcher"
	"github.com/moby/patternmatcher/ignorefile"
)

type Options struct {
	Home                          storage.Home
	Platform, Context, Dockerfile string
	Tags                          []string
	Target                        string
	Args                          map[string]string
	Pull, NoCache                 bool
	Output                        io.Writer
	Progress                      func(oci.Progress)
}

type builder struct {
	Options
	ctx     context.Context
	cache   string
	images  map[string]*oci.Image
	source  *vfs.FS
	copyBuf []byte
	managed string
	ignore  *patternmatcher.PatternMatcher
	lex     *shell.Lex
	globals variables
	stages  []instructions.Stage
	built   map[int]*stage
}

type stage struct {
	base    *oci.Image
	parent  string
	overlay string
	fs      *vfs.FS
	config  v1.Config
	args    variables
	cmdSet  bool
}

// Build publishes only the requested target. The caller owns the returned image.
func Build(ctx context.Context, opts Options) (*oci.Image, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if opts.Output == nil {
		opts.Output = io.Discard
	}
	for _, tag := range opts.Tags {
		if _, err := name.NewTag(tag); err != nil {
			return nil, err
		}
	}
	var err error
	opts.Platform, err = podkit.ResolvePlatform(opts.Platform)
	if err != nil {
		return nil, err
	}
	opts.Home, err = opts.Home.Managed()
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(opts.Context)
	if err != nil {
		return nil, fmt.Errorf("local build context: %w", err)
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("expected a local directory, got %q", opts.Context)
	}
	b := &builder{
		Options: opts, ctx: ctx, cache: opts.Home.Path("build"),
		built: make(map[int]*stage), images: make(map[string]*oci.Image),
	}
	abs, err := filepath.Abs(b.Context)
	if err != nil {
		return nil, err
	}
	if rel, err := filepath.Rel(abs, string(opts.Home)); err == nil && filepath.IsLocal(rel) {
		b.managed = path.Join("/", filepath.ToSlash(rel))
	}
	target, err := b.parse()
	if err != nil {
		return nil, err
	}
	finish, err := beginBuild(b.cache)
	if err != nil {
		return nil, err
	}
	defer finish()
	b.source = vfs.New()
	defer b.source.Close()
	if err := b.source.Mount(opts.Context, "/context", true); err != nil {
		return nil, err
	}
	defer func() {
		for _, img := range b.images {
			img.Close()
		}
	}()
	s, err := b.buildStage(target)
	if err != nil {
		return nil, err
	}
	return b.export(s)
}

func (b *builder) export(s *stage) (*oci.Image, error) {
	// A metadata-only instruction changes the image without changing the
	// filesystem checkpoint. Tags can be applied to either result.
	key := digest("podkit-export-v1", b.Platform, s.parent, s.config)
	index := filepath.Join(b.cache, "steps", "export-"+key)
	id, err := b.readIndex(index)
	if err != nil {
		return nil, err
	}
	if len(id) != 0 {
		if _, err := v1.NewHash(string(id)); err == nil {
			img, err := oci.TagImage(b.ctx, b.Home, string(id), b.Platform, b.Tags)
			if !errors.Is(err, os.ErrNotExist) {
				return img, err
			}
		}
	}
	fs, err := s.files()
	if err != nil {
		return nil, err
	}
	fmt.Fprintln(b.Output, "Exporting image")
	r, w := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.CloseWithError(fs.WriteTar(w))
	}()
	img, err := oci.Publish(b.ctx, b.Home, b.Platform, b.Tags, s.config, r)
	r.Close()
	<-done
	if err == nil {
		// Publication already succeeded. An index failure only costs a re-export.
		_ = b.writeIndex(index, []byte(img.Digest()))
	}
	return img, err
}

func (b *builder) parse() (int, error) {
	if b.Dockerfile == "" {
		b.Dockerfile = filepath.Join(b.Context, "Dockerfile")
		if _, err := os.Stat(b.Dockerfile); errors.Is(err, os.ErrNotExist) {
			b.Dockerfile = filepath.Join(b.Context, "Containerfile")
			if _, err := os.Stat(b.Dockerfile); errors.Is(err, os.ErrNotExist) {
				return 0, fmt.Errorf("%s: no Dockerfile or Containerfile", b.Context)
			}
		}
	}
	file, err := os.Open(b.Dockerfile)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	parsed, err := parser.Parse(file)
	var globals []instructions.ArgCommand
	if err == nil {
		b.stages, globals, err = instructions.Parse(parsed.AST, nil)
	}
	if err != nil {
		var loc *parser.LocationError
		if errors.As(err, &loc) && len(loc.Locations) > 0 && len(loc.Locations[0]) > 0 {
			return 0, b.at(loc.Locations[0], err)
		}
		return 0, fmt.Errorf("%s: %w", b.Dockerfile, err)
	}
	if len(b.stages) == 0 {
		return 0, fmt.Errorf("%s: missing FROM", b.Dockerfile)
	}
	b.lex = shell.NewLex(parsed.EscapeToken)
	// The build tools themselves run on the requested guest architecture.
	arch := strings.TrimPrefix(b.Platform, "linux/")
	b.globals = variables{
		"TARGETPLATFORM": b.Platform, "TARGETOS": "linux", "TARGETARCH": arch,
		"BUILDPLATFORM": b.Platform, "BUILDOS": "linux", "BUILDARCH": arch,
	}
	for _, arg := range globals {
		if err := b.declare(arg.Args, b.globals, b.globals); err != nil {
			return 0, b.at(arg.Location(), err)
		}
	}
	for i, st := range b.stages {
		if st.Name != "" {
			if _, duplicate := instructions.HasStage(b.stages[:i], st.Name); duplicate {
				return 0, b.at(st.Location, fmt.Errorf("duplicate stage %q", st.Name))
			}
		}
	}
	ignore, err := os.Open(b.Dockerfile + ".dockerignore")
	if errors.Is(err, os.ErrNotExist) {
		ignore, err = os.Open(filepath.Join(b.Context, ".dockerignore"))
	}
	if err == nil {
		defer ignore.Close()
		patterns, err := ignorefile.ReadAll(ignore)
		if err != nil {
			return 0, err
		}
		b.ignore, err = patternmatcher.New(patterns)
		if err != nil {
			return 0, fmt.Errorf("%s: %w", ignore.Name(), err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	if b.Target == "" {
		return len(b.stages) - 1, nil
	}
	if i, ok := b.previous(len(b.stages), b.Target); ok {
		return i, nil
	}
	return 0, fmt.Errorf("unknown target stage %q", b.Target)
}

func (b *builder) at(loc []parser.Range, err error) error {
	return fmt.Errorf("%s:%d: %w", b.Dockerfile, loc[0].Start.Line, err)
}

func (b *builder) previous(i int, from string) (int, bool) {
	if n, err := strconv.Atoi(from); err == nil {
		return n, n >= 0 && n < i
	}
	return instructions.HasStage(b.stages[:i], from)
}

func (b *builder) buildStage(i int) (*stage, error) {
	if s := b.built[i]; s != nil {
		return s, nil
	}
	def := b.stages[i]
	from, err := b.expand(def.BaseName, b.globals)
	if err != nil || from == "" {
		return nil, b.at(def.Location, fmt.Errorf("invalid base image %q", def.BaseName))
	}
	if def.Platform != "" {
		p, err := b.expand(def.Platform, b.globals)
		if err != nil {
			return nil, b.at(def.Location, err)
		}
		if p, err = podkit.ResolvePlatform(p); err != nil || p != b.Platform {
			return nil, b.at(def.Location, fmt.Errorf("expected platform %s, got %s", b.Platform, def.Platform))
		}
	}
	var parent *stage
	if n, ok := b.previous(i, from); ok {
		parent, err = b.buildStage(n)
		if err != nil {
			return nil, err
		}
	}
	for _, cmd := range def.Commands {
		if c, ok := cmd.(*instructions.CopyCommand); ok && c.From != "" {
			n, ok := b.previous(i, c.From)
			if !ok {
				return nil, b.at(cmd.Location(), fmt.Errorf("COPY --from: unknown previous stage %q", c.From))
			}
			if _, err := b.buildStage(n); err != nil {
				return nil, err
			}
		}
	}
	label := def.Name
	if label == "" {
		label = "stage-" + strconv.Itoa(i)
	}
	fmt.Fprintf(b.Output, "[%s 1/%d] %s\n", label, len(def.Commands)+1, def.SourceCode)
	s := &stage{args: variables{}, parent: "scratch"}
	switch {
	case parent != nil:
		s.base, s.overlay, s.parent = parent.base, parent.overlay, parent.parent
		s.config = *parent.config.DeepCopy()
		s.args = maps.Clone(parent.args)
	case !strings.EqualFold(from, "scratch"):
		img := b.images[from]
		if img == nil {
			opts := oci.Options{Home: b.Home, Platform: b.Platform, Progress: b.Progress}
			if b.Pull {
				opts.Pull = oci.PullAlways
			}
			img, err = oci.Pull(b.ctx, from, opts)
			if err != nil {
				return nil, b.at(def.Location, err)
			}
			b.images[from] = img
		}
		s.base, s.config, s.parent = img, img.Config(), img.Digest()
	}
	for j, cmd := range def.Commands {
		if err := b.ctx.Err(); err != nil {
			return nil, err
		}
		fmt.Fprintf(b.Output, "[%s %d/%d] %s\n", label, j+2, len(def.Commands)+1, cmd)
		if err := b.execute(s, i, cmd); err != nil {
			return nil, b.at(cmd.Location(), fmt.Errorf("%s: %w", cmd.Name(), err))
		}
	}
	b.built[i] = s
	return s, nil
}
