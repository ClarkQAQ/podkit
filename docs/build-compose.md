# Build and Compose

PodKit builds local images and runs Compose services with its own Linux runtime. The CLI uses the BuildKit Dockerfile parser and compose-go. All execution happens locally, with one host process per running service. No Docker socket, build server or Compose daemon is required.

Use the [counter project](../examples/compose/README.md) to try a multi-stage Go build and a three-service application. The commands below assume that `podkit` is on your `PATH` and that you start in the repository root.

## Build an image

```sh
podkit build -t counter:dev examples/compose/api
podkit build --target builder -t counter:builder examples/compose/api
podkit run --pull never counter:builder go version
podkit save -o counter.tar counter:dev
```

The argument is a local directory. PodKit looks for `Dockerfile`, then `Containerfile`. Use `-f FILE` for a different path. A file-specific ignore list such as `Dockerfile.dockerignore` takes precedence over the context's `.dockerignore`. Build output, source locations and cache hits go to stderr. The final digest goes to stdout.

| Option | Effect |
| --- | --- |
| `-t NAME[:TAG]` | Apply one or more tags by repeating this option. Omit it for an untagged image. |
| `--target STAGE` | Stop at a named stage. Only its dependencies and the stage itself run. |
| `--build-arg NAME[=VALUE]` | Set a declared `ARG`. Omitting the value looks it up in the host environment. Repeat for more arguments. |
| `--platform linux/arm64` or `linux/amd64` | Select one Linux architecture for the build. |
| `--pull` | Refresh base images before checking the step cache. |
| `--no-cache` | Re-execute steps while retaining writable cache mounts. |

### Dockerfile support

- Start with `FROM` and an image, a preceding stage or `scratch`. Use `AS` and `COPY --from` to select an earlier stage by name or number.
- Use `COPY` and local `ADD` for files and directories. `ADD` can unpack local tar and tar.gz archives. Copy options include `--chown` and octal `--chmod`.
- Use `ARG`, `ENV`, `WORKDIR`, `USER` and `SHELL` to configure steps. `RUN` accepts a shell command or an argument array. Each command runs with two virtual CPUs, 1 GiB of guest memory and direct networking.
- Set image metadata and startup behavior with `LABEL`, `EXPOSE`, `ENTRYPOINT` and `CMD`. Publish ports at runtime with `run -p` or Compose `ports`.
- The final stage becomes a single-layer image in the [local image store](cli.md#manage-images). Intermediate stages stay in the build cache. A failing step leaves the previous tagged image available.

Remote Git contexts, remote `ADD`, heredocs, secret and SSH mounts, cross-platform stages and multi-platform manifest lists are outside the supported subset.

### Cache files across builds

```dockerfile
RUN --mount=type=cache,id=go,target=/root/.cache/go-build,sharing=locked \
    CGO_ENABLED=0 go build -o /app main.go
```

A step can reuse its previous filesystem when its parent, platform, instruction, effective build inputs and copied files match. Changing an ignored file leaves the cache intact. Keep dependency manifests in a separate `COPY` before copying the rest of the source to reuse dependency installation.

A cache mount carries writable files across executions of `RUN`. Its contents stay out of the image. The mount is keyed by platform and `id`, which defaults to the target path. Choose `sharing=shared` for concurrent use, `locked` to wait for the previous writer, or `private` to allocate a separate directory when busy.

```sh
podkit builder prune
```

This removes both checkpoints and cache mounts in the selected home. Pruning skips an active build store. Images, containers and named volumes survive.

## Run a Compose project

```sh
cd examples/compose
podkit compose -p counter config
podkit compose -p counter up -d
podkit compose -p counter ps
podkit compose -p counter exec -T redis redis-cli PING
podkit compose -p counter logs web api
podkit compose -p counter down
```

Place project flags before the command. Repeat `-f FILE` to merge files, or let Compose discover `compose.yaml`, `compose.yml` or their `docker-compose` equivalents. Interpolation uses the shell environment and `.env` or `--env-file FILE`. Relative paths use the project directory. Use `config` to inspect the resolved YAML before creating resources.

The project name comes from `-p`, `COMPOSE_PROJECT_NAME`, the top-level `name`, or the directory name, in that order. For project `counter`, the default name for service `api` is `counter-api-1`. A service with only a build section gets image name `counter-api`.

### Image selection and updates

| Service definition | Local image present | Local image missing |
| --- | --- | --- |
| `image` | Reuse the image | Pull it |
| `build` | Reuse the project image | Build it locally |
| `build` and `image` | Reuse the specified tag | Build locally and apply the tag |

These are the default rules for `up`. Use `pull` to update explicit image references. Source edits take effect after `build` followed by `up`, or in one step with `up --build`. Use `--no-build` to require a local image for buildable services.

PodKit prepares all requested images before stopping any service. A build failure leaves running services in place. On success, `up` reuses unchanged containers and starts stopped ones. Changing only [storage limits](#storage-limits) restarts the affected containers with their files intact. Other launch settings or image digest changes trigger replacement, which discards the container's writable layer. Keep persistent data on a volume or in a host directory. A startup failure can leave a partially started project. Fix the cause and rerun `up`.

### Commands

| Command | Behavior |
| --- | --- |
| `config` | Resolve and validate the project without pulling or starting services. |
| `pull [SERVICE...]` | Refresh explicitly named images. |
| `build [--pull] [--no-cache] [--build-arg NAME=VALUE] [SERVICE...]` | Build images without replacing containers. |
| `up [-d] [SERVICE...]` | Start services and dependencies. In the foreground, follow logs and press Ctrl+C to stop attached services. |
| `up --force-recreate` or `up --no-recreate` | Force replacement or keep existing containers even when their definition changed. |
| `ps [-a] [-q]` | List project services, include stopped containers with `-a`, or print names with `-q`. |
| `logs [-f] [SERVICE...]` | Show output by service, optionally following it. |
| `exec [-T] SERVICE COMMAND [ARG...]` | Run another process in a running service. Use `-T` for scripts. |
| `start`, `stop`, `restart` | Operate on existing containers. Pass service names to select a subset. |
| `down [-v]` | Remove project containers and project-owned networks. Add `-v` to delete unreferenced project volumes. |

### Service configuration

Use `image`, `build`, `platform`, `command`, `entrypoint`, `user`, `working_dir`, `environment`, `env_file`, `hostname` and `container_name` to configure a service. Build settings include local `context`, `dockerfile`, `args`, `target`, `tags`, `pull` and `no_cache`. CPU and memory limits round up to whole virtual CPUs and MiB.

The short `depends_on` form waits for process startup. Use `condition: service_healthy` with an image or service health check to wait for readiness. The container worker runs `CMD` or `CMD-SHELL` probes after detached startup. For migration jobs use `condition: service_completed_successfully` to wait for a zero exit code.

Services share a project network by default. Use `networks` to attach a service to several local IPv4 networks. Service names and aliases resolve within shared networks. Each attachment has its own interface and retained IP. The highest `gw_priority` selects the default route. A network can declare one IPv4 subnet and assign static addresses.

```yaml
services:
  api:
    image: counter:dev
    networks:
      frontend:
        aliases: [counter-api]
      backend:
        ipv4_address: 10.91.0.10
networks:
  frontend: {}
  backend:
    ipam:
      config:
        - subnet: 10.91.0.0/24
```

Static IPs require a declared IPAM subnet or an existing external network. Use `ports` for host TCP and UDP mappings. Use `network_mode: direct` for direct networking or `network_mode: none` to disable networking. Existing external networks and volumes stay in place on `down -v`.

Volumes accept host directories and named volumes, including read-only mounts. On first use, a named volume receives the image directory's contents unless `volume.nocopy` is set. Guest ownership is stored separately from the host account. Cross-process file locking and shared memory mappings on host-backed volumes are unverified. Use the same [`--home`](cli.md#choose-where-data-lives) for every command in a project.

PodKit supports one container per service. Replica scaling, automatic restart policies and single-file bind mounts are outside this release. The example uses Nginx in single-process mode because the guest runtime currently lacks part of its worker-process setup.

### Storage limits

Set `x-podkit-size` on a service for its writable layer, on a long-form bind mount for a host directory or on a top-level named volume for all its users.

```yaml
services:
  worker:
    image: alpine:3.22
    command: [sleep, infinity]
    x-podkit-size: 1GiB
    volumes:
      - type: bind
        source: ./work
        target: /work
        x-podkit-size: 500MiB
      - data:/data
volumes:
  data:
    x-podkit-size: 10GiB
```

Create `./work` before starting the project. Omit the field to inherit a stored writable layer or volume limit. Set it to `0` to clear the limit. A bind mount with no limit can still add files to a directory used by another service with a limit. See [storage accounting](runtime.md#storage-accounting).

`compose start` and `compose restart` apply size changes to existing mounts. If a mount's source also changes, use `compose up` to apply the new mount. This replaces the container and discards its writable layer.

## Verification

On an Apple silicon Mac, the builder compiled and ran Go programs in both Linux guest architectures. The full counter example ran with Linux arm64 images, including an offline save/load cycle. The [repository checks](build.md) cross-compile the CLI for macOS, Linux and Windows on arm64 and amd64.
