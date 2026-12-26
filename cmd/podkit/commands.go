package main

import (
	"flag"
	"fmt"
	"strings"

	"github.com/ClarkQAQ/podkit"
)

const usageText = `podkit (--image FILE | --rootfs FILE | --restore FILE) [flags] [--] [PROGRAM [ARG...]]
podkit build [-f FILE] [-t TAG] [flags] DIRECTORY
podkit builder prune
podkit compose [-f FILE] [-p PROJECT] COMMAND [flags] [SERVICE...]
podkit pull [--pull missing|always|never] IMAGE
podkit save [-o FILE] IMAGE
podkit import FILE|- [REPOSITORY[:TAG]]
podkit load [-i FILE]
podkit run [-d] [flags] IMAGE [ARG...]
podkit exec [-it] NAME PROGRAM [ARG...]
podkit logs [-f] NAME
podkit images | rmi IMAGE... | inspect NAME_OR_IMAGE
podkit ps [-a] | start NAME | stop NAME... | restart NAME
podkit rename NAME NEW_NAME | rm NAME...
podkit image {pull|save|import|load|ls|inspect|rm}
podkit container {ls|inspect|run|exec|logs|start|stop|restart|rename|rm}
podkit network {create|ls|inspect|rm}

Use --platform linux/arm64 or --platform linux/amd64 to select a guest platform.
Use --home DIR before or after a command to select a local store.`

func platformFlag(fs *flag.FlagSet, platform *string) {
	fs.Func("platform", "Linux guest platform (linux/arm64 or linux/amd64)", func(value string) error {
		p, err := podkit.ResolvePlatform(value)
		if err == nil {
			*platform = p
		}
		return err
	})
}

// Only a leading --home may precede a subcommand. Keep the guest program
// and its arguments opaque, including anything following --.
func homePrefix(args []string) int {
	if len(args) == 0 {
		return 0
	}
	if len(args) > 1 && (args[0] == "--home" || args[0] == "-home") {
		return 2
	}
	if strings.HasPrefix(args[0], "--home=") || strings.HasPrefix(args[0], "-home=") {
		return 1
	}
	return 0
}

func run(args []string) (int, error) {
	i := homePrefix(args)
	if i >= len(args) {
		return execute("", args)
	}
	action, rest := args[i], args[i+1:]
	switch action {
	case "image", "container":
		if len(rest) == 0 || rest[0] == "--help" || rest[0] == "-h" {
			fmt.Println(usageText)
			return 0, nil
		}
		group := action
		var aliases map[string]string
		if group == "image" {
			aliases = map[string]string{
				"ls": "images", "list": "images", "rm": "rmi", "remove": "rmi", "inspect": "image-inspect",
				"pull": "pull", "save": "save", "import": "import", "load": "load",
			}
		} else {
			aliases = map[string]string{
				"ls": "ps", "list": "ps", "ps": "ps", "rm": "rm", "remove": "rm", "inspect": "container-inspect",
				"exec": "exec", "logs": "logs", "start": "start", "stop": "stop", "restart": "restart", "rename": "rename", "run": "run",
			}
		}
		action = aliases[rest[0]]
		if action == "" {
			return 2, fmt.Errorf("unknown %s command: %s", group, rest[0])
		}
		rest = rest[1:]
	case "images", "rmi", "inspect", "ps", "rm", "rename", "run", "exec", "logs", "start", "stop", "restart",
		"pull", "save", "import", "load", "network", "build", "builder", "compose":
	default:
		return execute("", args)
	}
	if i != 0 {
		rest = append(args[:i:i], rest...)
	}
	switch action {
	case "build":
		return buildCommand(rest)
	case "builder":
		return builderCommand(rest)
	case "compose":
		return composeCommand(rest)
	case "network":
		return networkCommand(rest)
	case "pull", "save", "import", "load":
		return transferImage(action, rest)
	case "run", "start", "restart":
		return execute(action, rest)
	case "stop":
		return stopCommand(rest)
	case "exec":
		return execCommand(rest)
	case "logs":
		return logsCommand(rest)
	default:
		return manage(action, rest)
	}
}
