package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"text/tabwriter"

	"github.com/ClarkQAQ/podkit/network/local"
	"github.com/ClarkQAQ/podkit/storage"
)

type localEndpoints []*local.Endpoint

func (endpoints localEndpoints) Close() error {
	var err error
	for _, e := range endpoints {
		err = errors.Join(err, e.Close())
	}
	return err
}

func (cfg *launchConfig) joinNetworks(home storage.Home, name string, resume bool) (localEndpoints, error) {
	attachments := slices.Clone(cfg.Networks)
	if len(attachments) == 0 {
		attachments = []local.Attachment{{Name: cfg.Network, IPAddress: cfg.IPAddress, Aliases: cfg.NetworkAliases}}
	}
	var endpoints localEndpoints
	for i, n := range attachments {
		if !resume {
			attachments[i].RequestedIP = n.IPAddress
		}
		n.Aliases = launchConfig{Hostname: cfg.Hostname, NetworkAliases: n.Aliases}.dnsAliases(name)
		e, err := n.Join(home, name)
		if err != nil {
			return nil, errors.Join(err, endpoints.Close())
		}
		endpoints = append(endpoints, e)
		attachments[i].IPAddress = e.Address()
		attachments[i].Reserved = nil
	}
	if len(cfg.Networks) > 0 {
		cfg.Networks = attachments
	}
	cfg.Network, cfg.IPAddress, cfg.NetworkAliases = attachments[0].Name, attachments[0].IPAddress, attachments[0].Aliases
	return endpoints, nil
}

const networkUsage = `podkit network create NAME
podkit network ls [-q]
podkit network inspect NAME
podkit network rm NAME [NAME...]`

func networkCommand(args []string) (int, error) {
	i := homePrefix(args)
	if i == len(args) || args[i] == "-h" || args[i] == "--help" {
		fmt.Println(networkUsage)
		return 0, nil
	}
	action := args[i]
	fs := flag.NewFlagSet("podkit network "+action, flag.ContinueOnError)
	dir := fs.String("home", "", "base directory for networks")
	var quiet bool
	suffix := " NAME"
	switch action {
	case "create", "inspect":
	case "ls", "list":
		suffix = ""
		fs.BoolVar(&quiet, "q", false, "only print network names")
		fs.BoolVar(&quiet, "quiet", false, "same as -q")
	case "rm", "remove":
		suffix = " NAME [NAME...]"
	default:
		return 2, fmt.Errorf("unknown network command: %s", action)
	}
	usage := "usage: " + fs.Name() + " [flags]" + suffix
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), usage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(append(args[:i:i], args[i+1:]...)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0, nil
		}
		return 2, err
	}
	home := storage.Home(*dir)
	var err error
	switch action {
	case "ls", "list":
		if fs.NArg() != 0 {
			return 2, errors.New(usage)
		}
		nets, e := local.List(home)
		if e != nil {
			return 1, e
		}
		out := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		if !quiet {
			fmt.Fprintln(out, "NAME\tSUBNET\tMEMBERS")
		}
		for _, n := range nets {
			if quiet {
				fmt.Fprintln(out, n.Name)
			} else {
				fmt.Fprintf(out, "%s\t%s\t%d\n", n.Name, n.Subnet, len(n.Members))
			}
		}
		err = out.Flush()
	case "rm", "remove":
		if fs.NArg() == 0 {
			return 2, errors.New(usage)
		}
		for _, name := range fs.Args() {
			if e := local.Remove(home, name); e != nil {
				err = errors.Join(err, e)
			} else {
				fmt.Println(name)
			}
		}
	case "create", "inspect":
		if fs.NArg() != 1 {
			return 2, errors.New(usage)
		}
		if action == "create" {
			n, e := local.Create(home, fs.Arg(0))
			if e != nil {
				return 1, e
			}
			fmt.Println(n.Name)
		} else {
			n, e := local.Inspect(home, fs.Arg(0))
			if e != nil {
				return 1, e
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			err = enc.Encode(n)
		}
	}
	if err != nil {
		return 1, err
	}
	return 0, nil
}
