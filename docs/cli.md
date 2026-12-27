# PodKit CLI

Build the [CLI](../cmd/podkit) from the repository root with Go 1.27.5 or later.

```sh
CGO_ENABLED=0 go build -o podkit ./cmd/podkit
./podkit run alpine:3.22 echo meow
```

The examples below use `podkit` on your `PATH`. To install from this checkout, run `CGO_ENABLED=0 go install ./cmd/podkit`. You can also replace `podkit` with `./podkit` throughout. Run `podkit` to list commands or `podkit run --help` for launch options.

- [Run a command](#run-a-command)
- [Manage containers](#manage-containers)
- [Connect services](#connect-services)
- [Manage images](#manage-images)
- [Build images and run Compose projects](#build-images-and-run-compose-projects)
- [Choose where data lives](#choose-where-data-lives)
- [Run from a file](#run-from-a-file)
- [Use an existing store](#use-an-existing-store)

## Run a command

```sh
podkit run alpine:3.22 uname -sm
podkit run --platform linux/amd64 alpine:3.22 uname -m
podkit run --platform linux/arm64 alpine:3.22 uname -m
podkit run --hostname builder alpine:3.22 hostname
podkit run -e MSG=hello --user nobody --dir /tmp alpine:3.22 sh -c 'id; pwd; echo "$MSG"'
podkit run --mount "$PWD:/work:ro" alpine:3.22 ls /work
```

Place PodKit flags before the image. Arguments after the image replace its `Cmd` and preserve its `Entrypoint`. Omit them to run the image's default command. The CLI returns the guest's exit code.

| Flag | Effect |
| --- | --- |
| `-e KEY=VALUE` | Set an environment variable. Repeat for additional variables. |
| `--hostname NAME` | Set the guest hostname (up to 64 bytes). The default is the container name, or `podkit` for an unnamed foreground run. |
| `--ip ADDRESS` | Choose an [IPv4 address](#assign-an-ip-address) on the built-in or a custom local network. |
| `--user USER[:GROUP]` | Override the image user and optional group by name or numeric ID. |
| `--dir PATH` | Choose a working directory inside the guest. |
| `--cap-add NAME` | Grant a guest capability. Use `SYS_ADMIN` for guest mount operations or `SYS_CHROOT` for changing the root directory. Repeat to grant both. |
| `--mount HOST:/GUEST[:ro]` | Mount a host directory. Append `:ro` for read-only access. Repeat for multiple mounts. |
| `--volume NAME:/GUEST[:ro]` | Create or reuse a named volume under the current home. |
| `--rootfs-size SIZE` | Limit the container's writable layer in 4 KiB pages. |
| `--mount-size /GUEST=SIZE` | Set a host mount or named volume limit by guest path. Repeat for multiple mounts. |
| `--platform PLATFORM` | Select `linux/arm64` or `linux/amd64`. The short forms `arm64` and `amd64` also work. |
| `--memory MIB` | Set the guest address-space budget in MiB. The default is 256. |
| `--cpus N` | Set the guest CPU count. New VMs default to Go's available parallelism (`GOMAXPROCS`). See [CPU scheduling](runtime.md#cpu-memory-and-code-reuse). |
| `--tty` | Attach a guest terminal. Foreground runs do this automatically when standard input is a terminal. Use `--tty=false` to keep stdout and stderr separate. |
| `--trace`, `--stats` | Write a system call trace or execution counters to standard error in the foreground or to the container log when detached. |
| `--interpreter` | Use the reference interpreter instead of the JIT. |

For an interactive shell, run `podkit run -it --name tools alpine:3.22 sh`. PodKit supplies `LANG=C.UTF-8` unless the image or command sets it. You can install terminal tools such as `btop`, `htop` and `nano` with `apk add --no-cache btop htop nano`. Monitoring tools see guest processes and network counters. CPU time is an estimate based on scheduled guest work.

## Limit storage

```sh
mkdir -p work
podkit run -d --name worker --rootfs-size 1GiB \
  --mount "$PWD/work:/work" --mount-size /work=500MiB \
  --volume data:/data --mount-size /data=10GiB alpine:3.22 sleep infinity
podkit restart -d --rootfs-size 2GiB worker
```

Use bytes or a unit such as `MiB` or `GiB`. Pass `0` to clear a limit. Set limits on `run`, `start` or `restart`. Changing the writable layer's size takes effect on the next start and preserves its files.

The writable layer, each host mount and each named volume have independent budgets. A named volume keeps its limit across containers. A host directory takes the limit of each mount. Existing files count toward the mount's limit. See [storage accounting](runtime.md#storage-accounting).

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
| `podkit ps [-a]` | List running containers with their networks, IP addresses and published ports. Add `-a` to include stopped containers and their reserved IPs. |
| `podkit inspect NAME` | Show JSON details including the image digest, launch settings and assigned IP, even when stopped. |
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

A foreground `run` without a name or persistent disk discards its writes at exit. With `-d`, PodKit generates a name if you omit one. Naming a container pins its platform and manifest digest and gives it a persistent writable layer. `start`, `restart`, `rename` and `exec` preserve the platform. An explicit conflicting platform fails before a restart stops the container. Use another name to run the other architecture alongside it.

The default hostname follows the container name after a rename and fits within Linux's 64-byte limit. An explicit `--hostname` survives renames and restarts. Inside the container, the hostname resolves to its current IPv4 address, or to loopback with `--network off`.

Running `podkit run --name NAME` again with the same image uses the new command-line settings. A successful launch saves them for `start` and `restart`. Even `--pull always` checks the pinned digest for an existing container. To try an updated tag, choose a new container name.

## Connect services

Containers in the same home join the built-in `podkit` network by default. To give a group of containers a separate network, create one and select it with `--network`.

```sh
podkit network create app
podkit run -d --name web --hostname origin --network app --network-alias api alpine:3.22 \
  nc -lk -s 0.0.0.0 -p 8080 -e /bin/echo hello
podkit network inspect app
podkit run --network app alpine:3.22 nc web 8080
# hello
podkit run --network app alpine:3.22 nc origin 8080
# hello
podkit stop web
podkit rm web
podkit network rm app
```

On the same local network, the container name (`web`), explicit hostname (`origin`) and network alias (`api`) all resolve to the same IPv4 address. Each also works with the network suffix, such as `origin.app`. Repeat `--network-alias` for additional names. Names are case-insensitive and stay reserved until the container stops.

Bind the service to `0.0.0.0` or the assigned address so peers can reach it. Peers can use TCP, UDP and IPv4 ping. Different networks have separate names and private routes.

| `--network` | Guest connectivity |
| --- | --- |
| `podkit` | Built-in network with name resolution, a private IPv4 address and outbound access. |
| A custom name | A separate local network with the same capabilities. |
| `direct` | Outbound access with `10.0.2.15` on `eth0`, outside the local container networks. |
| `off` | Loopback only. Image pulls still run on the host. |
| `socks5://…`, `ws://…`, `wss://…` | SOCKS5 or Wisp transport with `10.0.2.16` on `eth0`. |

### Assign an IP address

Named containers keep their IPv4 address across stops, restarts and renames, even when PodKit chose the address automatically. An unnamed foreground run releases its address on exit.

Use `podkit network ls` to check the subnet. Each local network gets a `/24` from `10.89.0.0/16`. Choose an unused address ending in `.2` through `.254`. A fresh home uses `10.89.0.0/24` for `podkit`.

```sh
podkit run --name worker --ip 10.89.0.42 alpine:3.22 hostname -i
# 10.89.0.42
podkit start worker
# 10.89.0.42
podkit inspect worker
podkit rm worker
```

`podkit inspect NAME` shows the reserved `ip_address`. Only running containers appear in network membership and DNS. To change the address, run the stopped container again with the same name and image and a new `--ip`. Deleting the container, changing its IP or switching networks releases the old address.

Stop all members before removing a custom network. If you recreate it with a different subnet, run the container again with an address in the new subnet. The built-in network is permanent.

### Publish ports to the host

```sh
podkit run -d --name cache -p 16379:6379 redis:7-alpine
podkit inspect cache
```

Once Redis is ready, run `redis-cli -p 16379 PING` on the host. To clean up, run `podkit stop cache` followed by `podkit rm cache`.

Use `-p [HOST:]HOSTPORT:PORT[/tcp|/udp]` for each mapping. The host address defaults to `127.0.0.1` and the protocol to TCP. For UDP, try `-p 127.0.0.1:5353:53/udp`. A host port of `0` requests a free port. PodKit prints the assigned address on standard error and lists it in `ps`. Forwarding targets the guest loopback address and ends with the container.

## Manage images

Use a Docker Hub short name, fully qualified reference, tag, digest or unique local image ID. A single-platform image, manifest digest or local ID supplies its own platform. A multi-platform index defaults to the host architecture. On Apple Silicon this is `linux/arm64` even when the CLI runs under Rosetta.

Tags and index digests have separate cache entries for each platform. Use `--platform` with `pull`, `run`, `save`, `inspect` and `rmi` to select a variant. If only the other variant of a multi-platform index is cached, `--pull never` reports a cache miss. `images` and `ps` list the platform and accept `--platform` as a filter.

```sh
podkit pull --platform linux/arm64 alpine:3.22
podkit pull --platform linux/amd64 alpine:3.22
podkit images
podkit image inspect alpine:3.22
podkit run --pull never --network off alpine:3.22 cat /etc/alpine-release
```

`pull`, `run` and `save` accept `--pull missing` (cache first), `--pull always` (refresh the manifest) and `--pull never` (cache only). `podkit pull` prints the digest to stdout even on a cache hit. Downloads report layer progress and merging on standard error. Redirected logs record completed stages.

`podkit images -q` prints one ID per digest. Use `--no-trunc` for the full digest. If a name matches both a container and an image, `inspect` selects the container. Use `image inspect` or `container inspect` to select explicitly.

`podkit rmi IMAGE...` removes tags or images. Removing one of several tags leaves the shared image in place. Removing the last tag or specifying an ID removes the image unless a container pins it. The CLI reports which containers still use that digest. The `image` subcommands include `ls`, `rm`, `inspect`, `pull`, `save`, `load` and `import`.

### Move images offline

```sh
podkit save -o alpine.tar alpine:3.22
podkit --home ./offline load -i alpine.tar
podkit --home ./offline run --pull never alpine:3.22 uname -m
podkit --home ./offline import alpine.tar local/alpine:dev
```

- `save` writes a single-layer OCI layout tar with a Docker archive manifest. It includes the merged base filesystem, image configuration, platform and source digest. Container writes and live processes stay out of the archive.
- `load` keeps the archived tags. Use standard streams to transfer an image directly with `podkit save alpine:3.22 | podkit --home ./offline load`.
- `import FILE|- [REPOSITORY[:TAG]]` accepts PodKit, Docker save, OCI layout and plain root filesystem tars, including gzip-compressed input. Supply a tag to replace the archived names. For an untagged archive, PodKit uses `local/import` with the first 12 hex digits of the digest as its tag. A plain root filesystem starts with `/bin/sh`. For `load` and `import`, a single-platform archive keeps its architecture. A multi-platform archive or plain filesystem defaults to the host architecture. Use `--platform` to select another architecture.

## Build images and run Compose projects

```sh
podkit build -t counter:dev examples/compose/api
podkit compose -p counter -f examples/compose/compose.yaml up -d
podkit compose -p counter -f examples/compose/compose.yaml ps
podkit compose -p counter -f examples/compose/compose.yaml down
```

Use `podkit compose` in the project directory to discover the Compose file automatically. In `ps`, each network matches the IP in the same position. Use `podkit inspect NAME` for a structured list of attachments. See [Build and Compose](build-compose.md) for supported instructions, cache controls, service updates and storage.

## Choose where data lives

Use `--home DIR` before or after the subcommand, before positional arguments. Use the same home for subsequent commands. The [Go SDK](sdk.md) uses the same layout through `oci.Options.Home`.

| Path under the home directory | Contents |
| --- | --- |
| `oci/` | Image archives, configuration, tags and download staging files. |
| `build/steps/`, `build/mounts/` | Build checkpoints and writable cache mounts. |
| `compose/<project>/` | Service names, project resources and lifecycle lock. |
| `volumes/<name>/` | Named volume data, guest ownership and project metadata. |
| `containers/<name>/` | Image binding, launch settings including the reserved IP, writable disk, lock, extents and background log. |
| `networks/` | Network subnets and live address leases. |

Without `--home`, PodKit manages these directories under `~/.podkit` and resolves explicit relative file paths from the working directory. With an explicit home, relative `--data`, `--data-dir`, `--save` and `--restore` paths resolve under it. Mount sources, archive imports and exports, `--image` and `--rootfs` still use host paths.

Use at most one of `--name`, `--data FILE` and `--data-dir DIR`. Detached runs always have a container name, so `--data` and `--data-dir` require a foreground run. A named container stores its image reference, digest and platform in `image.json` and the most recent launch settings in `launch.json`. A background process appends to `output.log`. The CLI communicates with it through `control.sock` on macOS and Linux or a loopback TCP port on Windows. Output from `exec` goes directly to the caller.

## Run from a file

Use `--image` to open an archive produced by `podkit save` without importing it. Use `--rootfs` for a filesystem tar or tar.gz. Specify `--platform` when the filesystem targets a different architecture from the host. A saved image or snapshot supplies its own platform and rejects a conflicting `--platform`. To manage a named container or publish ports, import the archive and use `run`.

```sh
podkit --image alpine.tar --data work.ugfs -- sh -c 'echo persisted > /etc/marker'
podkit --image alpine.tar --data work.ugfs -- cat /etc/marker
podkit --image alpine.tar --save task.snap -- sh -c 'echo saved > /tmp/marker'
podkit --restore task.snap -- cat /tmp/marker
```

File launches use `direct` networking by default. `--save` captures a VM snapshot after the command exits. Use `--restore FILE` to run another command or `--restore FILE --attach ID` to reconnect to a saved terminal session. Restore reuses the saved CPU count and memory budget. Explicit `--cpus` and `--memory` values must match the snapshot. See [snapshot compatibility](runtime.md#files-and-snapshots).

## Use an existing store

Use the same `--home` path to list and reopen containers created with the current format. Each `image.json` records a binding version, a Linux platform and the pinned image digest. PodKit rejects bindings without the current version or a supported platform. If an older store contains such containers, choose a fresh home and create new containers there.

```sh
podkit --home ./state images
podkit --home ./state ps -a
```

Containers keep their saved network name on `start`. Use `--network NAME` on a new peer in the same home to join that network.
