package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/ClarkQAQ/podkit/oci"
	"github.com/ClarkQAQ/podkit/storage"

	"github.com/google/go-containerregistry/pkg/name"
)

type listOptions struct {
	quiet, full, all bool
	platform         string
}

func manage(action string, args []string) (int, error) {
	fs := flag.NewFlagSet("podkit "+strings.Replace(action, "-", " ", 1), flag.ContinueOnError)
	dir := fs.String("home", "", "base directory for images and containers")
	var list listOptions
	var allQuiet bool
	if action != "rename" && action != "rm" {
		platformFlag(fs, &list.platform)
	}
	if action == "images" || action == "ps" {
		fs.BoolVar(&list.quiet, "q", false, "only print image IDs or container names")
		fs.BoolVar(&list.quiet, "quiet", false, "same as -q")
		fs.BoolVar(&list.full, "no-trunc", false, "print complete image digests")
		if action == "ps" {
			fs.BoolVar(&list.all, "a", false, "include stopped containers")
			fs.BoolVar(&list.all, "all", false, "same as -a")
			fs.BoolVar(&allQuiet, "aq", false, "same as -a -q")
			fs.BoolVar(&allQuiet, "qa", false, "same as -a -q")
		}
	}
	usage := "usage: " + fs.Name() + " [flags]" + map[string]string{
		"rmi": " IMAGE [IMAGE...]", "rm": " NAME [NAME...]", "rename": " NAME NEW_NAME",
		"image-inspect": " IMAGE", "container-inspect": " NAME", "inspect": " NAME_OR_IMAGE",
	}[action]
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), usage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0, nil
		}
		return 2, err
	}
	home := storage.Home(*dir)
	var err error
	switch action {
	case "images", "ps":
		if fs.NArg() != 0 {
			return 2, errors.New(usage)
		}
		out := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		if action == "images" {
			err = list.printImages(out, home)
		} else {
			if allQuiet {
				list.quiet, list.all = true, true
			}
			err = list.printContainers(out, home)
		}
		err = errors.Join(err, out.Flush())
	case "rm", "rmi":
		if fs.NArg() == 0 {
			return 2, errors.New(usage)
		}
		for _, target := range fs.Args() {
			if e := removeLocal(action, home, target, list.platform); e != nil {
				err = errors.Join(err, e)
			}
		}
	case "rename":
		if fs.NArg() != 2 {
			return 2, errors.New(usage)
		}
		err = oci.RenameContainer(home, fs.Arg(0), fs.Arg(1))
	default:
		if fs.NArg() != 1 {
			return 2, errors.New(usage)
		}
		err = inspect(action, home, fs.Arg(0), list.platform)
	}
	if err != nil {
		return 1, err
	}
	return 0, nil
}

func removeLocal(action string, home storage.Home, target, platform string) error {
	if action == "rm" {
		if err := oci.RemoveContainer(home, target); err != nil {
			return err
		}
		fmt.Println(target)
		return nil
	}
	result, err := oci.RemoveImagePlatform(home, target, platform)
	for _, ref := range result.Untagged {
		fmt.Println("Untagged:", shortRef(ref))
	}
	if result.Deleted != "" {
		fmt.Println("Deleted:", result.Deleted)
	}
	return err
}

func (o listOptions) imageID(digest string) string {
	if o.full {
		return digest
	}
	_, id, _ := strings.Cut(digest, ":")
	return id[:min(12, len(id))]
}

func shortRef(ref string) string {
	if repo, ok := strings.CutPrefix(ref, name.DefaultRegistry+"/"); ok {
		return strings.TrimPrefix(repo, "library/")
	}
	return ref
}

func (o listOptions) printImages(out io.Writer, home storage.Home) error {
	images, err := oci.ListImages(home)
	if err != nil {
		return err
	}
	if !o.quiet {
		fmt.Fprintln(out, "REPOSITORY\tTAG\tIMAGE ID\tCACHED\tSIZE\tPLATFORM")
	}
	for _, img := range images {
		if o.platform != "" && o.platform != img.Platform {
			continue
		}
		id := o.imageID(img.Digest)
		if o.quiet {
			fmt.Fprintln(out, id)
			continue
		}
		refs := img.References
		if len(refs) == 0 {
			refs = []string{"<none>"}
		}
		for _, ref := range refs {
			repo := shortRef(ref)
			tag := "<none>"
			if i := strings.LastIndexByte(repo, ':'); i > strings.LastIndexByte(repo, '/') {
				repo, tag = repo[:i], repo[i+1:]
			}
			fmt.Fprintf(out, "%s\t%s\t%s\t%s\t%s\t%s\n", repo, tag, id, img.Created.Local().Format("2006-01-02 15:04"), byteSize(img.Size), img.Platform)
		}
	}
	return nil
}

func (o listOptions) printContainers(out io.Writer, home storage.Home) error {
	list := oci.ListContainers
	if o.quiet {
		list = oci.ListContainerStatuses
	}
	containers, err := list(home)
	if err != nil {
		return err
	}
	if !o.quiet {
		fmt.Fprintln(out, "NAME\tIMAGE\tIMAGE ID\tSTATUS\tNETWORK\tIP\tSIZE\tPORTS\tPLATFORM")
	}
	for _, c := range containers {
		if !o.all && !c.Running || o.platform != "" && o.platform != c.Platform {
			continue
		}
		if o.quiet {
			fmt.Fprintln(out, c.Name)
			continue
		}
		status := "stopped"
		if c.Running {
			status = "running"
		}
		cfg, err := readLaunch(c.Dir)
		if err != nil {
			return err
		}
		ref, _, _ := strings.Cut(shortRef(c.Reference), "@")
		net := containerNetwork(c, cfg)
		network, ip := net.columns(cfg)
		fmt.Fprintf(out, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", c.Name, ref, o.imageID(c.Digest), status,
			network, ip, byteSize(c.Size), strings.Join(net.Ports, ", "), c.Platform)
	}
	return nil
}

func (info networkInfo) columns(cfg launchConfig) (string, string) {
	if len(info.Networks) == 0 {
		name, _, proxy := strings.Cut(cfg.Network, "://")
		if proxy && (name == "ws" || name == "wss") {
			name = "wisp"
		}
		return cmp.Or(name, "-"), cmp.Or(info.IPAddress, "-")
	}
	var names, ips []string
	for _, n := range info.Networks {
		ip := "-"
		if n.IPAddress.IsValid() {
			ip = n.IPAddress.String()
		}
		names = append(names, n.Name)
		ips = append(ips, ip)
	}
	return strings.Join(names, ","), strings.Join(ips, ",")
}

func inspect(action string, home storage.Home, target, platform string) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if action == "container-inspect" || action == "inspect" && filepath.IsLocal(target) && filepath.Base(target) == target {
		c, err := oci.InspectContainer(home, target)
		if err == nil {
			if err := checkContainerPlatform(c, platform); err != nil {
				return err
			}
			cfg, err := readLaunch(c.Dir)
			if err != nil {
				return err
			}
			return enc.Encode(struct {
				oci.ContainerInfo
				networkInfo
				Launch launchConfig `json:"launch,omitzero"`
			}{c, containerNetwork(c, cfg), cfg})
		}
		if action == "container-inspect" || !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	img, err := oci.InspectImagePlatform(home, target, platform)
	if action == "inspect" && errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("container or image %q: %w", target, os.ErrNotExist)
	}
	if err != nil {
		return err
	}
	return enc.Encode(img)
}

func checkContainerPlatform(c oci.ContainerInfo, platform string) error {
	if platform != "" && platform != c.Platform {
		return fmt.Errorf("container %q platform mismatch: requested %s, got %s", c.Name, platform, c.Platform)
	}
	return nil
}
