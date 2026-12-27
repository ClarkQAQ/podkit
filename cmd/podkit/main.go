package main

import (
	"bufio"
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/internal/linux"
	"github.com/ClarkQAQ/podkit/network"
	"github.com/ClarkQAQ/podkit/network/local"
	"github.com/ClarkQAQ/podkit/network/wisp"
	"github.com/ClarkQAQ/podkit/oci"
	"github.com/ClarkQAQ/podkit/storage"
	"github.com/ClarkQAQ/podkit/storage/snapshot"

	"golang.org/x/term"
)

type mounts []podkit.Mount

func (m *mounts) String() string { return fmt.Sprint([]podkit.Mount(*m)) }
func (m *mounts) Set(s string) error {
	ro := strings.HasSuffix(s, ":ro")
	if ro {
		s = strings.TrimSuffix(s, ":ro")
	}
	// Match the guest's absolute path, including when the host path has a drive letter.
	i := strings.LastIndex(s, ":/")
	if i <= 0 {
		return errors.New("expected HOST:/GUEST[:ro]")
	}
	*m = append(*m, podkit.Mount{HostPath: s[:i], GuestPath: s[i+1:], ReadOnly: ro})
	return nil
}
func main() {
	code, err := run(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		if code == 0 {
			code = 1
		}
	}
	os.Exit(code)
}

func execute(action string, args []string) (int, error) {
	imageMode := action != ""
	resume := action == "start" || action == "restart"
	usage := usageText
	if action == "run" {
		usage = "podkit run [flags] IMAGE [ARG...]"
	} else if resume {
		usage = "podkit " + action + " [flags] NAME"
	}
	fs := flag.NewFlagSet(strings.TrimSpace("podkit "+action), flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), usage)
		fs.PrintDefaults()
	}
	var cfg podkit.Config
	platformFlag(fs, &cfg.Platform)
	var cmd podkit.Command
	var opts oci.Options
	var launch launchConfig
	sizes := storageSizes{}
	sizes.flags(fs)
	var root, savedImage, restore, attach, pull, ref string
	var timeout int
	var detached, interactive bool
	homeDir := fs.String("home", "", "base directory for images, containers, networks, data and snapshots")
	if !resume {
		fs.Var(&launch.Mounts, "mount", "HOST:/GUEST[:ro]")
		fs.Func("volume", "NAME:/GUEST[:ro] (repeatable)", launch.addVolume)
		fs.IntVar(&launch.MemoryMiB, "memory", 0, "guest memory in MiB")
		fs.IntVar(&launch.CPUs, "cpus", 0, "guest CPUs")
		fs.BoolVar(&launch.Interpret, "interpreter", false, "execute through the reference interpreter")
		fs.StringVar(&cfg.DataFile, "data", "", "persistent filesystem file")
		fs.StringVar(&cfg.DataDir, "data-dir", "", "persistent filesystem directory")
		fs.StringVar(&launch.Hostname, "hostname", "", "set the guest hostname and register it on the local network")
		fs.StringVar(&launch.User, "user", "", "guest user or UID, optionally followed by :GROUP")
		fs.Func("cap-add", "add guest SYS_ADMIN or SYS_CHROOT (repeatable)", launch.addCapability)
		fs.StringVar(&launch.Dir, "dir", "", "guest working directory")
		defaultNetwork := "direct"
		if imageMode {
			defaultNetwork = local.DefaultName
		}
		fs.StringVar(&launch.Network, "network", defaultNetwork, "local network name, direct, off, socks5://… or wss://…")
		fs.Func("ip", "use a specific IPv4 address on the local network", func(s string) error {
			ip, err := netip.ParseAddr(s)
			if err != nil || !ip.Is4() {
				return errors.New("expected an IPv4 address")
			}
			launch.IPAddress = ip
			return nil
		})
	}
	if imageMode {
		fs.BoolVar(&detached, "d", false, "run in the background")
		fs.BoolVar(&detached, "detach", false, "same as -d")
		fs.BoolVar(&interactive, "i", false, "keep stdin open when detached")
		fs.BoolVar(&interactive, "interactive", false, "same as -i")
		fs.StringVar(&pull, "pull", "missing", "missing, always or never")
	}
	switch action {
	case "restart":
		stopFlags(fs, &timeout)
	case "run":
		fs.StringVar(&opts.Name, "name", "", "persistent container name")
		fs.Func("network-alias", "local network DNS alias (repeatable)", func(alias string) error {
			launch.NetworkAliases = append(launch.NetworkAliases, alias)
			return nil
		})
		fs.Func("p", "publish [HOST:]HOSTPORT:PORT[/tcp|/udp] (repeatable)", func(s string) error {
			launch.Ports = append(launch.Ports, s)
			return nil
		})
		launch.Env = make(map[string]string)
		fs.Func("e", "set KEY=VALUE (repeatable)", envFlag(launch.Env))
	case "":
		fs.StringVar(&savedImage, "image", "", "open an image created by podkit save")
		fs.StringVar(&root, "rootfs", "", "Linux root archive (tar or tar.gz)")
		fs.StringVar(&restore, "restore", "", "open a machine snapshot")
		fs.StringVar(&attach, "attach", "", "resume a terminal session")
	}
	trace := fs.Bool("trace", false, "trace system calls")
	stats := fs.Bool("stats", false, "print execution counters")
	save := fs.String("save", "", "save a machine snapshot after exit")
	tty := fs.Bool("tty", term.IsTerminal(int(os.Stdin.Fd())), "attach a guest terminal")
	if imageMode && action != "restart" {
		fs.BoolVar(tty, "t", *tty, "same as --tty")
		args = runFlags(fs, args)
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0, nil
		}
		return 2, err
	}
	if !imageMode {
		if len(args) == 0 {
			fmt.Println(usageText)
			return 0, nil
		}
		sources := 0
		for _, path := range []string{root, savedImage, restore} {
			if path != "" {
				sources++
			}
		}
		if sources != 1 {
			return 2, errors.New("specify one of --image, --rootfs or --restore, or use podkit run IMAGE")
		}
	}
	home := storage.Home(*homeDir)
	var restarting *oci.ContainerInfo
	if resume {
		if fs.NArg() != 1 || timeout < 0 {
			return 2, errors.New(usage)
		}
		opts.Name = fs.Arg(0)
		info, err := oci.ContainerStatus(home, opts.Name)
		if err != nil {
			return 1, err
		}
		if err := checkContainerPlatform(info, cfg.Platform); err != nil {
			return 1, err
		}
		cfg.Platform = info.Platform
		launch, err = readLaunch(info.Dir)
		if err != nil {
			return 1, err
		}
		if info.Running {
			if action == "start" {
				return 1, fmt.Errorf("container %q is already running", opts.Name)
			}
			restarting = &info
		}
	} else if imageMode {
		if fs.NArg() == 0 {
			return 2, errors.New("expected an image name")
		}
		ref, launch.Args = fs.Arg(0), fs.Args()[1:]
	}
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "i", "interactive":
			launch.Interactive = interactive
		case "d", "detach":
			launch.Detached = detached
		case "tty", "t":
			if f.Name == "tty" || action != "restart" {
				launch.TTY = tty
			}
		}
	})
	var parent io.Reader = os.Stdin
	if os.Getenv(workerEnv) == "compose" {
		input := bufio.NewReader(os.Stdin)
		settings, err := readWorkerSettings(input)
		if err != nil {
			return 1, err
		}
		parent = input
		if resume {
			for target, size := range settings.StorageSizes {
				if old, ok := launch.StorageSizes[target]; !ok || old != size {
					sizes[target] = size
				}
			}
			launch.StorageSizes = settings.StorageSizes
		} else {
			launch, sizes = settings, settings.StorageSizes
		}
	}
	if err := sizes.resolve(launch); err != nil {
		return 2, err
	}
	if launch.StorageSizes == nil {
		launch.StorageSizes = sizes
	} else {
		maps.Copy(launch.StorageSizes, sizes)
	}
	if launch.StoragePending {
		sizes = launch.StorageSizes
		launch.StoragePending = false
	}
	if launch.Detached && !isWorker() {
		return detach(action, args)
	}
	if launch.Detached && opts.Name == "" {
		opts.Name = strings.ToLower(rand.Text()[:12])
	}
	if opts.Name != "" && !resume {
		for i, m := range launch.Mounts {
			host, err := filepath.Abs(m.HostPath)
			if err != nil {
				return 1, err
			}
			launch.Mounts[i].HostPath = host
		}
	}
	if launch.TTY != nil {
		*tty = *launch.TTY
	}
	var ports []portMapping
	for _, spec := range launch.Ports {
		port, err := parsePort(spec)
		if err != nil {
			return 2, err
		}
		ports = append(ports, port)
	}
	cfg.MemoryMiB, cfg.CPUs, cfg.Interpret = launch.MemoryMiB, launch.CPUs, launch.Interpret
	cfg.Hostname = launch.Hostname
	// Only bind mounts need their saved limit replayed. The writable layer
	// and named volumes keep their limits across SDK and CLI opens.
	cfg.RootFSSizeBytes = sizes.limit("/")
	cfg.Mounts = slices.Clone(launch.Mounts)
	for i, m := range cfg.Mounts {
		cfg.Mounts[i].SizeBytes = launch.StorageSizes.limit(m.GuestPath)
	}
	if len(launch.Volumes) > 0 {
		if !resume && launch.Project == "" {
			for _, v := range launch.Volumes {
				if err := createVolume(home, v.Name, "", false); err != nil {
					return 1, err
				}
			}
		}
		mounts, err := volumeMounts(home, launch.Volumes, sizes)
		if err != nil {
			return 1, err
		}
		cfg.Volumes = mounts
	}
	traceOutput := struct{ io.Writer }{os.Stderr}
	if *trace {
		cfg.Trace = &traceOutput
	}
	if len(launch.Networks) > 0 {
		launch.Network = launch.Networks[0].Name
	} else if imageMode && launch.Network == "" {
		launch.Network = local.DefaultName
	}
	var localNetwork bool
	switch {
	case launch.Network == "off":
	case launch.Network == "" || launch.Network == "direct":
		cfg.Network = &network.Config{Mode: network.Direct}
	case strings.HasPrefix(launch.Network, "socks5://"):
		cfg.Network = &network.Config{Mode: network.SOCKS5, ProxyURL: launch.Network, RemoteDNS: true}
	case strings.HasPrefix(launch.Network, "ws://") || strings.HasPrefix(launch.Network, "wss://"):
		w, err := wisp.New(launch.Network)
		if err != nil {
			return 2, err
		}
		defer w.Close()
		cfg.Network = &network.Config{Transport: w, RemoteDNS: true}
	case strings.Contains(launch.Network, "://"):
		return 2, errors.New("unknown network mode")
	default:
		localNetwork = true
	}
	if !localNetwork && len(launch.NetworkAliases) != 0 {
		return 2, errors.New("--network-alias requires a local network")
	}
	if !localNetwork && launch.IPAddress.IsValid() {
		return 2, errors.New("--ip requires a local network")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	watchParent(ctx, cancel, parent)
	var active atomic.Pointer[podkit.Process]
	interrupts := make(chan os.Signal, 1)
	signal.Notify(interrupts, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(interrupts)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case sig := <-interrupts:
				p := active.Load()
				if p == nil {
					cancel() // Stop an in-progress pull and clean up its staging directory.
					return
				}
				if sig == syscall.SIGTERM {
					p.Signal("TERM")
				} else {
					p.Signal("INT")
				}
			}
		}
	}()
	var vm *podkit.VM
	var err error
	opts.Home, opts.Pull, opts.Args = home, oci.PullPolicy(pull), launch.Args
	if launch.Project != "" {
		opts.PinnedDigest = launch.ImageDigest
		opts.InitContainer = func(dir string) error {
			// OCI creates the container before opening the disk or seeding
			// volumes. Retry these limits until startup saves the final launch.
			initial := launch
			initial.StoragePending = len(launch.StorageSizes) > 0
			return writeJSON(filepath.Join(dir, "launch.json"), initial)
		}
		opts.Entrypoint = launch.Entrypoint
		opts.ClearCmd = launch.Args != nil || launch.Entrypoint != nil
	}
	if restarting != nil {
		if err := opts.Pull.Validate(); err != nil {
			return 2, err
		}
		if err := stopContainer(*restarting, timeout); err != nil {
			return 1, err
		}
	}
	var endpoints localEndpoints
	if localNetwork {
		endpoints, err = launch.joinNetworks(home, opts.Name, resume)
		if err != nil {
			return 1, err
		}
		defer endpoints.Close()
		cfg.Network = &network.Config{Tunnel: endpoints[0]}
		for _, endpoint := range endpoints[1:] {
			cfg.Network.ExtraTunnels = append(cfg.Network.ExtraTunnels, endpoint)
		}
	}
	if imageMode {
		progress := pullOutput{out: os.Stderr, tty: progressTTY()}
		opts.Progress = progress.show
		vm, cmd, err = oci.Open(ctx, ref, opts, cfg)
		progress.finish()
	} else {
		cfg.DataFile, err = home.Output(cfg.DataFile)
		if err != nil {
			return 1, err
		}
		cfg.DataDir = home.Path(cfg.DataDir)
		vm, err = openRoot(ctx, cfg, root, savedImage, home.Path(restore))
	}
	if err != nil {
		return 1, err
	}
	defer vm.Close()
	var containerDir string
	if opts.Name != "" {
		info, err := oci.ContainerStatus(home, opts.Name)
		if err != nil {
			return 1, err
		}
		containerDir = info.Dir
		if !resume {
			old, err := readLaunch(containerDir)
			if err != nil {
				return 1, err
			}
			if old.Project != launch.Project || old.Service != launch.Service {
				return 1, fmt.Errorf("container %q has a different project owner, use podkit start %s to resume it", opts.Name, opts.Name)
			}
		}
	}
	switch {
	case savedImage != "":
		cmd = vm.Entrypoint(fs.Args()...)
		if cmd.Path == "" {
			return 1, errors.New("image has no command specified")
		}
	case !imageMode && fs.NArg() != 0:
		cmd.Path, cmd.Args = fs.Arg(0), fs.Args()[1:]
	case !imageMode:
		cmd.Path = "/bin/sh"
	}
	var published networkInfo
	if cfg.Network != nil {
		published.IPAddress = cfg.Network.GuestAddress().String()
		published.Networks = launch.Networks
	}
	for _, mapping := range ports {
		port, err := vm.Publish(mapping.network, mapping.host, mapping.guest)
		if err != nil {
			return 1, err
		}
		published.Ports = append(published.Ports, fmt.Sprintf("%s:%d/%s", port.Addr(), mapping.guest, mapping.network))
		fmt.Fprintf(os.Stderr, "%s %s -> %d\n", mapping.network, port.Addr(), mapping.guest)
	}
	if launch.User != "" {
		cmd.User = launch.User
	}
	cmd.Capabilities |= launch.Capabilities
	if launch.Dir != "" {
		cmd.Dir = launch.Dir
	}
	maps.Copy(cmd.Env, launch.Env)
	cmd.PTY = *tty
	cmd.MergeStderr = cmd.PTY || isWorker()
	stdout, stderr := os.Stdout, os.Stderr
	if isWorker() {
		log, err := os.OpenFile(filepath.Join(containerDir, logName), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			return 1, err
		}
		defer log.Close()
		stdout, stderr, traceOutput.Writer = log, log, log
	}
	restoreTTY, err := prepareTerminal(&cmd)
	if err != nil {
		return 1, err
	}
	if restoreTTY != nil {
		defer restoreTTY()
	}
	// An exec session can select a different user from the entrypoint.
	base := cmd
	if imageMode {
		cmd.EnableUserSwitch()
	}
	var p *podkit.Process
	if attach != "" {
		p, err = vm.Attach(ctx, attach, cmd.Cols, cmd.Rows, true)
	} else {
		p, err = vm.Spawn(ctx, cmd)
	}
	if err != nil {
		return 1, err
	}
	active.Store(p)
	var closeSession func()
	if opts.Name != "" {
		if err := writeJSON(filepath.Join(containerDir, "launch.json"), launch); err != nil {
			return 1, err
		}
		closeSession, err = startSession(ctx, containerDir, vm, p, base, published)
		if err != nil {
			return 1, err
		}
	}
	var finishStatus func(int) error
	if launch.Project != "" {
		finishStatus, err = trackStatus(ctx, containerDir, vm, cmd, launch.Healthcheck, launch.HealthStartInterval)
		if err != nil {
			closeSession()
			return 1, err
		}
	}
	if isWorker() {
		if err := workerReady(opts.Name); err != nil {
			if finishStatus != nil {
				err = errors.Join(err, finishStatus(1))
			}
			closeSession()
			return 1, err
		}
		if !launch.Interactive {
			p.Stdin.Close()
		}
	} else if cmd.PTY || attach != "" {
		go func() { io.Copy(p.Stdin, os.Stdin); p.Stdin.Close() }()
	} else {
		linux.BindStdin(p, os.Stdin)
	}
	var output sync.WaitGroup
	output.Go(func() { io.Copy(stdout, p.Stdout) })
	output.Go(func() { io.Copy(stderr, p.Stderr) })
	if restoreTTY != nil {
		go watchResize(ctx, cmd.Cols, cmd.Rows, p.Resize)
	}
	end, err := p.Wait()
	if finishStatus != nil {
		err = errors.Join(err, finishStatus(end.ExitCode))
	}
	if closeSession != nil {
		closeSession()
	}
	err = errors.Join(err, endpoints.Close())
	if *stats {
		fmt.Fprintf(stderr, "%+v\n", vm.Stats())
	}
	if err == nil && *save != "" {
		img, e := vm.Snapshot(ctx)
		if e != nil {
			return 1, e
		}
		path, e := home.Output(*save)
		if e != nil {
			return 1, e
		}
		f, e := os.Create(path)
		if e != nil {
			return 1, e
		}
		if e = errors.Join(img.Encode(f), f.Close()); e != nil {
			return 1, e
		}
	}
	err = errors.Join(err, vm.Close())
	output.Wait()
	if err != nil && isWorker() {
		fmt.Fprintln(stderr, err)
	}
	return end.ExitCode, err
}

func openRoot(ctx context.Context, cfg podkit.Config, root, savedImage, restore string) (*podkit.VM, error) {
	if restore != "" {
		data, err := os.ReadFile(restore)
		if err != nil {
			return nil, err
		}
		cfg.Restore, err = snapshot.Decode(data)
		if err != nil {
			return nil, err
		}
		return podkit.Open(ctx, cfg)
	}
	f, err := os.Open(cmp.Or(root, savedImage))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if savedImage == "" {
		cfg.RootFS = f
	} else {
		img, err := oci.ReadPlatform(f, cfg.Platform)
		if err != nil {
			return nil, err
		}
		defer img.Close()
		cfg.Image = img
	}
	return podkit.Open(ctx, cfg)
}
