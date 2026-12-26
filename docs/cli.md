# PodKit CLI

Build the [CLI](../cmd/podkit) from the repository root with Go 1.27.3 or later.

```sh
CGO_ENABLED=0 go build -o podkit ./cmd/podkit
./podkit run alpine:3.22 echo meow
```

The examples below use `podkit` on your `PATH`. To install from this checkout, run `CGO_ENABLED=0 go install ./cmd/podkit`. You can also replace `podkit` with `./podkit` throughout. Run `podkit` to list commands or `podkit run --help` for launch options.

- [Run a command](#run-a-command)
- [Manage containers](#manage-containers)
- [Connect services](#connect-services)
- [Manage images](#manage-images)
- [Choose where data lives](#choose-where-data-lives)
- [Run from a file](#run-from-a-file)
- [Use an existing store](#use-an-existing-store)

## Run a command

```sh
podkit run alpine:3.22 uname -sm
podkit run --hostname builder alpine:3.22 hostname
podkit run -e MSG=hello --user nobody --dir /tmp alpine:3.22 sh -c 'id; pwd; echo "$MSG"'
podkit run --mount "$PWD:/work:ro" alpine:3.22 ls /work
```

Place PodKit flags before the image. Arguments after the image replace its `Cmd` and preserve its `Entrypoint`. Omit them to run the image's default command. The CLI returns the guest's exit code.

| Flag | Effect |
| --- | --- |
| `-e KEY=VALUE` | Set an environment variable. Repeat for additional variables. |
| `--hostname NAME` | Set the guest hostname (up to 64 bytes). The default is the container name, or `podkit` for an unnamed foreground run. |
| `--user USER[:GROUP]` | Override the image user and optional group by name or numeric ID. |
| `--dir PATH` | Choose a working directory inside the guest. |
| `--mount HOST:/GUEST[:ro]` | Mount a host directory. Append `:ro` for read-only access. Repeat for multiple mounts. |
| `--memory MIB` | Set the guest address-space budget in MiB. The default is 256. |
| `--cpus N` | Set the guest-visible CPU count. The default is one. See [CPU scheduling](runtime.md#cpu-memory-and-code-reuse). |
| `--tty` | Attach a guest terminal. Use `--tty=false` for separate output streams in a terminal. |
| `--trace`, `--stats` | Write a system call trace or execution counters to standard error. |
| `--interpreter` | Use the reference interpreter instead of the JIT. |

For an interactive shell, run `podkit run -it --name tools alpine:3.22 sh`. PodKit supplies `LANG=C.UTF-8` unless the image or command sets it. You can install terminal tools such as `btop`, `htop` and `nano` with `apk add --no-cache btop htop nano`. Monitoring tools see guest processes and network counters. CPU time is an estimate based on scheduled guest work.

## Manage containers

Start a background container, write a file and read it after a restart.

```sh
podkit run -d --name dev alpine:3.22 sleep infinity
podkit exec dev hostname
# dev
podkit exec dev sh -c 'echo hello > /tmp/message'
podkit stop dev
podkit start -d dev
podkit exec dev cat /tmp/message
```

A detached container has its own host process. The CLI prints its name when the main command starts. Check application readiness separately before connecting to a server. The container stops when its main command exits.

Use `podkit exec -it dev sh` to open another shell. Exiting that shell leaves the main process running. To use a shell as the main process, run `podkit run -dit --name shell alpine:3.22 sh`. The `-i` flag keeps its standard input open.

### Lifecycle commands

| Command | Effect |
| --- | --- |
| `podkit ps [-a]` | List running named containers and their published ports. Include stopped containers with `-a`. |
| `podkit inspect NAME` | Show JSON details including the image digest, launch settings and active network address. |
| `podkit exec [-it] NAME PROGRAM [ARG...]` | Start a process in a running foreground or background container. |
| `podkit logs [-f] NAME` | Read the background process's output. Use `-f` to follow it until the container stops. |
| `podkit stop [-t SECONDS] NAME...` | Send TERM, then KILL after 10 seconds. Set `-t 0` to kill immediately. |
| `podkit start NAME`, `podkit restart NAME` | Reuse the saved launch settings. Override the mode with `-d` or `--detach=false`. |
| `podkit rename NAME NEW_NAME` | Rename a stopped container, preserving its files and settings. |
| `podkit rm NAME...` | Delete stopped containers and their writable layers. Cached images stay in the store. |

The same operations are available under `podkit container`, including `podkit container ls` and `podkit container run`. For scripts, `podkit ps -aq` prints all container names. Use `--no-trunc` for full image digests in list output.

### Processes and persistence

`exec` shares the running container's files, process table and network. It inherits the launch environment, user and working directory. Override these for one process with `-e KEY=VALUE`, `-u USER[:GROUP]` and `-w DIR`. Use `-i` to forward input and `-t` for a terminal with merged output streams.

```sh
printf 'hello\n' | podkit exec -i dev cat
podkit exec -w /tmp -e FILE=message dev sh -c 'cat "$FILE"'
podkit stop dev
podkit rm dev
```

A foreground `run` without a name or persistent disk discards its writes at exit. With `-d`, PodKit generates a name if you omit one. Naming a container pins its original platform manifest digest and gives it a persistent writable layer.

The default hostname follows the container name after a rename and fits within Linux's 64-byte limit. An explicit `--hostname` survives renames and restarts. Inside the container, the hostname resolves to its current IPv4 address, or to loopback with `--network off`. Other containers still reach the service by container name or `--network-alias`.

Running `podkit run --name NAME` again with the same image uses the new command-line settings. A successful launch saves them for `start` and `restart`. Even `--pull always` checks the pinned digest for an existing container. To try an updated tag, choose a new container name.

## Connect services

Containers in the same home join the built-in `podkit` network by default. To give a group of containers a separate network, create one and select it with `--network`.

```sh
podkit network create app
podkit run -d --name web --network app --network-alias api alpine:3.22 \
  nc -lk -s 0.0.0.0 -p 8080 -e /bin/echo hello
podkit network inspect app
podkit run --network app alpine:3.22 nc api 8080
# hello
podkit stop web
podkit rm web
podkit network rm app
```

A service listening on `0.0.0.0` or the assigned address is reachable by container name, alias, network-qualified name such as `web.app`, or IPv4 address. Use `--network-alias` more than once for additional names. Peers can use TCP, UDP and IPv4 ping. Different networks have separate names and private routes.

| `--network` | Guest connectivity |
| --- | --- |
| `podkit` | Built-in network with name resolution, a private IPv4 address and outbound access. |
| A custom name | A separate local network with the same capabilities. |
| `direct` | Outbound access with `10.0.2.15` on `eth0`, outside the local container networks. |
| `off` | Loopback only. Image pulls still run on the host. |
| `socks5://…`, `ws://…`, `wss://…` | SOCKS5 or Wisp transport with `10.0.2.16` on `eth0`. |

`podkit network ls` shows subnets and active member counts. Add `-q` for names only. Each local network gets a `/24` from `10.89.0.0/16`. A fresh home uses `10.89.0.0/24` for `podkit`. The assigned IPv4 address is the only address on `eth0` and may change after a restart.

Stop all members before removing a custom network. Recreate it under the same name before restarting a container that used it. The built-in network is permanent.

### Publish ports to the host

```sh
podkit run -d --name cache -p 16379:6379 redis:7-alpine
podkit inspect cache
```

Once Redis is ready, run `redis-cli -p 16379 PING` on the host. To clean up, run `podkit stop cache` followed by `podkit rm cache`.

Use `-p [HOST:]HOSTPORT:PORT[/tcp|/udp]` for each mapping. The host address defaults to `127.0.0.1` and the protocol to TCP. For UDP, try `-p 127.0.0.1:5353:53/udp`. A host port of `0` requests a free port. PodKit prints the assigned address on standard error and lists it in `ps`. Forwarding targets the guest loopback address and ends with the container.

## Manage images

PodKit selects a `linux/arm64` image from a public registry. Use a Docker Hub short name, fully qualified reference, tag, digest or unique local image ID.

```sh
podkit pull alpine:3.22
podkit images
podkit image inspect alpine:3.22
podkit run --pull never --network off alpine:3.22 cat /etc/alpine-release
```

`pull`, `run` and `save` accept `--pull missing` (cache first), `--pull always` (refresh the manifest) and `--pull never` (cache only). A cache hit is silent. Downloads report layer progress and merging on standard error. Redirected logs record completed stages.

`podkit images -q` prints one ID per digest. Use `--no-trunc` for the full digest. If a name matches both a container and an image, `inspect` selects the container. Use `image inspect` or `container inspect` to select explicitly.

`podkit rmi IMAGE...` removes tags or images. Removing one of several tags leaves the shared image in place. Removing the last tag or specifying an ID removes the image unless a container pins it. The CLI reports which containers still use that digest. The `image` subcommands include `ls`, `rm`, `inspect`, `pull`, `save`, `load` and `import`.

### Move images offline

```sh
podkit save -o alpine.tar alpine:3.22
podkit --home ./offline load -i alpine.tar
podkit --home ./offline run --pull never alpine:3.22 uname -m
podkit --home ./offline import alpine.tar local/alpine:dev
```

- `save` writes a single-layer OCI layout tar with a Docker archive manifest. It includes the merged base filesystem, image configuration and source digest. Container writes and live processes stay out of the archive.
- `load` keeps the archived tags. Use standard streams to transfer an image directly with `podkit save alpine:3.22 | podkit --home ./offline load`.
- `import FILE|- [REPOSITORY[:TAG]]` accepts PodKit, Docker save, OCI layout and plain arm64 root filesystem tars, including gzip-compressed input. Supply a tag to replace the archived names. For an untagged archive, PodKit uses `local/import` with the first 12 hex digits of the digest as its tag. A plain root filesystem starts with `/bin/sh`.

## Choose where data lives

Use `--home DIR` before or after the subcommand, before positional arguments. Use the same home for subsequent commands. The [Go SDK](sdk.md) uses the same layout through `oci.Options.Home`.

| Path under the home directory | Contents |
| --- | --- |
| `oci/` | Image archives, configuration, tags and download staging files. |
| `containers/<name>/` | Image binding, launch settings, writable disk, lock, extents and background log. |
| `networks/` | Network subnets and address leases. |

Without `--home`, PodKit manages these directories under `~/.podkit` and resolves explicit relative file paths from the working directory. With an explicit home, relative `--data`, `--data-dir`, `--save` and `--restore` paths resolve under it. Mount sources, archive imports and exports, `--image` and `--rootfs` still use host paths.

Choose one of `--name`, `--data FILE` and `--data-dir DIR`. A named container stores its image reference in `image.json` and the most recent launch settings in `launch.json`. A background process appends to `output.log`. The CLI communicates with it through `control.sock` on macOS and Linux or a loopback TCP port on Windows. Output from `exec` goes directly to the caller.

## Run from a file

Use `--image` to open an archive produced by `podkit save` without importing it. Use `--rootfs` for an arm64 filesystem tar or tar.gz. To manage a named container or publish ports, import the archive and use `run`.

```sh
podkit --image alpine.tar --data work.ugfs -- sh -c 'echo persisted > /etc/marker'
podkit --image alpine.tar --data work.ugfs -- cat /etc/marker
podkit --image alpine.tar --save task.snap -- sh -c 'echo saved > /tmp/marker'
podkit --restore task.snap -- cat /tmp/marker
```

File launches use `direct` networking by default. `--save` captures a VM snapshot after the command exits. Use `--restore` to run another command or `--attach ID` to reconnect to a saved terminal session. See [snapshot compatibility](runtime.md#files-and-snapshots).

## Use an existing store

PodKit leaves earlier data directories in place. To reuse a Linlet store, pass its path to each command.

```sh
podkit --home "$HOME/.linlet" images
podkit --home "$HOME/.linlet" ps -a
```

Existing containers keep their saved network name on `start`. For example, a container saved on `linlet` still joins that network. Use `--network linlet` on a new peer in the same home to reach it. New containers otherwise join `podkit`. Older saved images retain their original digest when read or imported.
