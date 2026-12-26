package build

import (
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/ClarkQAQ/podkit/internal/vfs"
	"github.com/moby/buildkit/frontend/dockerfile/instructions"
)

type variables map[string]string

func (v variables) Get(k string) (string, bool) { s, ok := v[k]; return s, ok }
func (v variables) Keys() []string              { return slices.Sorted(maps.Keys(v)) }

func (s *stage) environment() variables {
	env := maps.Clone(s.args)
	for _, kv := range s.config.Env {
		k, v, _ := strings.Cut(kv, "=")
		env[k] = v
	}
	return env
}

func (b *builder) expand(word string, env variables) (string, error) {
	v, _, err := b.lex.ProcessWord(word, env)
	return v, err
}

func (b *builder) declare(args []instructions.KeyValuePairOptional, values, env variables) error {
	for _, a := range args {
		v, ok := b.Args[a.Key]
		if !ok && a.Value != nil {
			var err error
			v, err = b.expand(*a.Value, env)
			if err != nil {
				return err
			}
			ok = true
		}
		if !ok {
			v, ok = b.globals[a.Key]
		}
		if ok {
			values[a.Key] = v
		}
	}
	return nil
}

func (s *stage) argv(c instructions.ShellDependantCmdLine) []string {
	if !c.PrependShell || len(c.CmdLine) == 0 {
		return c.CmdLine
	}
	sh := s.config.Shell
	if len(sh) == 0 {
		sh = []string{"/bin/sh", "-c"}
	}
	return append(slices.Clone(sh), c.CmdLine...)
}

func (s *stage) absolute(name string) string {
	if path.IsAbs(name) {
		return path.Clean(name)
	}
	return path.Join("/", s.config.WorkingDir, name)
}

func (b *builder) execute(s *stage, index int, cmd instructions.Command) error {
	env := s.environment()
	if arg, ok := cmd.(*instructions.ArgCommand); ok {
		return b.declare(arg.Args, s.args, env)
	}
	if exp, ok := cmd.(instructions.SupportsSingleWordExpansion); ok {
		if err := exp.Expand(func(w string) (string, error) { return b.expand(w, env) }); err != nil {
			return err
		}
	}
	cfg := &s.config
	switch c := cmd.(type) {
	case *instructions.EnvCommand:
		for _, p := range c.Env {
			cfg.Env = slices.DeleteFunc(cfg.Env, func(pair string) bool { return strings.HasPrefix(pair, p.Key+"=") })
			if !c.Unset {
				cfg.Env = append(cfg.Env, p.String())
			}
		}
	case *instructions.LabelCommand:
		if cfg.Labels == nil {
			cfg.Labels = map[string]string{}
		}
		for _, p := range c.Labels {
			if c.Unset {
				delete(cfg.Labels, p.Key)
			} else {
				cfg.Labels[p.Key] = p.Value
			}
		}
	case *instructions.ExposeCommand:
		if cfg.ExposedPorts == nil {
			cfg.ExposedPorts = map[string]struct{}{}
		}
		for _, arg := range c.Ports {
			ports, err := b.lex.ProcessWords(arg, env)
			if err != nil {
				return err
			}
			for _, spec := range ports {
				port, proto, ok := strings.Cut(spec, "/")
				if !ok {
					proto = "tcp"
				}
				lo, hi, ranged := strings.Cut(port, "-")
				if !ranged {
					hi = lo
				}
				begin, e1 := strconv.ParseUint(lo, 10, 16)
				end, e2 := strconv.ParseUint(hi, 10, 16)
				if e1 != nil || e2 != nil || begin == 0 || end < begin || (proto != "tcp" && proto != "udp" && proto != "sctp") {
					return fmt.Errorf("invalid port %q", spec)
				}
				for n := begin; n <= end; n++ {
					cfg.ExposedPorts[strconv.FormatUint(n, 10)+"/"+proto] = struct{}{}
				}
			}
		}
	case *instructions.UserCommand:
		cfg.User = c.User
	case *instructions.WorkdirCommand:
		if c.Path == "" {
			return errors.New("empty directory")
		}
		cfg.WorkingDir = s.absolute(c.Path)
		return b.cached(s, c.String(), cfg.WorkingDir, func(fs *vfs.FS) error { return fs.MkdirAll(cfg.WorkingDir, 0755) })
	case *instructions.ShellCommand:
		cfg.Shell = c.Shell
	case *instructions.CmdCommand:
		cfg.Cmd = s.argv(c.ShellDependantCmdLine)
		s.cmdSet = true
	case *instructions.EntrypointCommand:
		cfg.Entrypoint = s.argv(c.ShellDependantCmdLine)
		if !s.cmdSet {
			cfg.Cmd = nil
		}
	case *instructions.RunCommand:
		return b.run(s, c)
	case *instructions.CopyCommand:
		if c.Link || c.Parents || len(c.ExcludePatterns) != 0 {
			return errors.New("unsupported COPY option")
		}
		src := b.source
		if c.From != "" {
			n, _ := b.previous(index, c.From)
			var err error
			src, err = b.built[n].files()
			if err != nil {
				return err
			}
		}
		return b.copy(s, src, c.String(), c.SourcesAndDest, c.Chown, c.Chmod, false)
	case *instructions.AddCommand:
		if c.Link || c.KeepGitDir != nil || c.Checksum != "" || len(c.ExcludePatterns) != 0 {
			return errors.New("unsupported ADD option")
		}
		return b.copy(s, b.source, c.String(), c.SourcesAndDest, c.Chown, c.Chmod, c.Unpack == nil || *c.Unpack)
	default:
		return fmt.Errorf("unsupported instruction %s", cmd.Name())
	}
	return nil
}
