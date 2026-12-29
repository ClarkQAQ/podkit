# Go SDK

PodKit runs Linux arm64 and amd64 programs inside your Go process. Each `*podkit.VM` owns a guest filesystem, process table and network stack. You can run several commands in one VM or open multiple VMs from the same image.

The [examples](../examples/README.md) include instructions for using a local checkout from a separate Go module.

## Choose the guest architecture

Use `oci.Options{Platform: podkit.LinuxAMD64}` or
`podkit.Config{Platform: podkit.LinuxARM64}`. If both fields are set they must
agree. Use `podkit.HostPlatform()` to inspect the host default and
`vm.Platform()` for a running VM. A raw root filesystem must contain
executables for the selected platform. Named containers, persistent layers
and snapshots retain their architecture. To change it, open a new VM with
a matching filesystem. A process can run both platforms concurrently.

For a new VM, `Config.CPUs` defaults to `runtime.GOMAXPROCS(0)`. Set it to
one for single-CPU execution. Restoring a snapshot uses its saved CPU count.

## Run a command

`oci.Open` prepares a VM and its initial command. You can edit the command, set up port forwarding and then start the guest process. This function passes a message through the guest environment and returns the output of an Alpine shell.

```go
package demo

import (
	"context"
	"fmt"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/oci"
	"github.com/ClarkQAQ/podkit/storage"
)

func Echo(ctx context.Context, message string) ([]byte, error) {
	vm, cmd, err := oci.Open(ctx, "alpine:3.22", oci.Options{
		Home: storage.Home("./state"),
		Args: []string{"sh", "-c", `printf '%s\n' "$MSG"`},
	}, podkit.Config{})
	if err != nil {
		return nil, err
	}
	defer vm.Close()

	cmd.Env["MSG"] = message
	result, err := vm.Exec(ctx, cmd, nil)
	if err != nil {
		return nil, err
	}
	if result.ExitCode != 0 {
		return nil, fmt.Errorf("guest exited with status %d: %s", result.ExitCode, result.Stderr)
	}
	return result.Stdout, nil
}
```

`Args` replaces the image's `Cmd` and preserves its `Entrypoint`. Omit `Args` to run the image's default command. The returned `podkit.Command` also carries the image's environment, user and working directory.

`Command.Capabilities` is a Linux guest capability bitmask. A command that mounts a guest filesystem needs `1 << 21` (`CAP_SYS_ADMIN`). A command that switches its root directory needs `1 << 18` (`CAP_SYS_CHROOT`). Combine bits with `|` when both operations are required.

For package managers, call `cmd.EnableUserSwitch()` after choosing the guest user and before `vm.Spawn`. For root commands this sets `Command.NoNewPrivs` and adds `CAP_SETUID` and `CAP_SETGID`, matching the CLI's image defaults.

## Choose an image source

With `oci.Open`, leave `Config.Image`, `RootFS` and `Restore` unset. For more control, call `podkit.Open` with one of those fields.

| Source | How to open it |
| --- | --- |
| [Reusable OCI image](../examples/oci/main.go) | Call `oci.Pull` once and pass the image as `Config.Image` to each VM. Use `vm.Entrypoint()` for the default command or pass replacement arguments. |
| [Saved image](../examples/archive/main.go) | Pass the result of `oci.Read(r)` as `Config.Image`. This reads a PodKit archive directly without touching the registry or cache. Use `oci.ReadPlatform(r, platform)` to require a specific architecture. |
| Root filesystem | Set `Config.RootFS` to an `io.Reader` containing a tar or tar.gz archive. Supply an explicit `podkit.Command`. |
| [Snapshot](../examples/snapshot/main.go) | Set `Config.Restore` to the result of `snapshot.Decode(data)`. Use an explicit command or reattach to a saved session. |

The caller owns the image and any input files. Close a reusable image after the last `podkit.Open` returns. Keep a file or `bytes.Reader` passed to `oci.Read` available while using the image. PodKit buffers non-seekable input in memory.

### Cache and archives

`oci.Options.Home` selects the same storage directory as the CLI's `--home`. The SDK uses `~/.podkit` when you omit it. The default policy, `oci.PullMissing`, checks the cache first. Use `oci.PullAlways` to check the registry or `oci.PullNever` to require a cached image. Set `Options.Progress` to receive serialized pull events, including per-layer byte counts. A local cache hit emits no events.

- Export an image by reference with `oci.Save(ctx, ref, w, opts)` or write an open image with `img.WriteTo(w)`. The archive contains the merged base filesystem and image configuration. Container writes stay local.
- Call `oci.Load(ctx, r, opts)` to keep archived tags or `oci.Import(ctx, r, tag, opts)` to assign a new tag. Both return an image to close.
- Inspect and manage cached images with `oci.ListImages`, `oci.InspectImage` and `oci.RemoveImage`. When a tag has multiple architectures, use `oci.InspectImagePlatform(home, tag, platform)` or `oci.RemoveImagePlatform(home, tag, platform)` to select one variant.

## Keep files between runs

Set `oci.Options.Name` to create a [named container](../examples/persist/main.go). PodKit pins its image digest and stores a writable layer under `containers/<name>/` in the selected home. Close the VM before reopening the container and check the close error for any failure to flush writes.

`oci.Open` uses the container name as the guest hostname. Set `podkit.Config{Hostname: "builder"}` to override it. An unnamed VM uses `podkit`. Snapshots preserve the hostname.

To reopen an existing container by name, pass an empty image reference to `oci.Open` with the same `Name` and `Home`. Supply the command overrides, port mappings and network configuration for each run. Use `oci.ListContainers`, `oci.InspectContainer`, `oci.RenameContainer` and `oci.RemoveContainer` to manage local containers.

For an unnamed VM, choose `Config.DataFile` or `Config.DataDir` to persist writes. Leaving both empty gives the VM a temporary writable layer.

## Set storage limits

Pass byte counts to `podkit.Open` or `oci.Open`. This configuration gives the writable layer 1 GiB, the host directory 500 MiB and the shared volume 10 GiB.

```go
cfg := podkit.Config{
	RootFSSizeBytes: new(int64(1 << 30)),
	Mounts: []podkit.Mount{{
		HostPath: "./work", GuestPath: "/work", SizeBytes: new(int64(500 << 20)),
	}},
	Volumes: []podkit.Volume{{
		Dir: "./volumes/data", GuestPath: "/data", SizeBytes: new(int64(10 << 30)),
	}},
}
```

Create `./work` before opening the VM. PodKit manages the volume's data and metadata under `Volume.Dir`. All VMs using that volume share its limit. Each host directory mount has its own limit, including mounts added through `vm.Mount`. Supply the mounts again when reopening a VM.

A nil limit inherits the writable disk or named volume's stored setting. New storage and host mounts with no limit are unrestricted. Pass a pointer to zero to clear a limit. Change the writable layer's limit when reopening the VM. See [storage accounting](runtime.md#storage-accounting) for page sizes, existing files and external writes.

## Access guest files

Use `vm.Files` with absolute guest paths before starting a command, while it runs or after it exits. To modify a stopped persistent container, reopen it and use the returned VM. The [persistence example](../examples/persist/main.go) does this without starting a second guest command.

```go
func UpdateConfig(ctx context.Context, vm *podkit.VM, data []byte) error {
	if err := vm.Files.MkdirAll(ctx, "/data/app", 0o755); err != nil {
		return err
	}
	return vm.Files.WriteFile(ctx, "/data/app/config.json", data, 0o644)
}
```

- `ReadFile` and `WriteFile` transfer complete files. If a replacement exceeds the PodKit quota, `WriteFile` returns an error matching `syscall.ENOSPC` and preserves the previous contents.
- `Open` and `OpenFile` return a `*podkit.File` for streaming with `io.Copy`. Pass Go's `os.O_*` flags to `OpenFile`. A stream can write a prefix and return the number of bytes written with an error. `os.O_TRUNC` truncates when the file opens.
- `ReadDir` and `Stat` return standard Go directory entries and file information. Use `Mkdir`, `MkdirAll`, `Rename`, `Remove` and `Chmod` to manage paths. `Remove` accepts files and empty directories.

File operations use the VM's default mount namespace and respect read-only mounts. Close handles when finished. Closing the VM invalidates remaining handles.

Use `File.ReadAt` and `File.WriteAt` for positioned I/O. `Lstat` and `Readlink` inspect a symlink. `Symlink`, `Link` and `Chown` set up links and owners. `FileInfo.Sys()` returns a `podkit.FileStat`. `RemoveAll` deletes a subtree without following symlinks or crossing mounts.

Stage a transfer on the destination mount, then call `Files.Replace(ctx, stage, dst, overwrite)`. When `overwrite` is false, an existing destination returns an error matching `fs.ErrExist`. When true, the staged entry replaces the whole destination, including any directory contents. If a volume cannot exchange two entries, PodKit temporarily renames the old entry and attempts to restore it on failure. This protects guest operations during the call. A host crash can interrupt the rename sequence.

For a conditional move, confirm the destination first. Run the final source comparison and removal together in `Files.Exclusive(ctx, func(f *podkit.Files) error { ... })`. Call `f.CheckMoveSource(ctx, source)` in that callback to detect open writable handles, aliases and writable shared mappings anywhere in the source tree. A conflict matches `syscall.EBUSY`. Use only the supplied handle and close all its files before returning. Guest CPUs and competing SDK operations wait for the callback. Complete any network transfers beforehand. External writers on the host or in other VMs require their own synchronization.

### Read a stopped container

```go
view, err := oci.OpenFiles(ctx, "", oci.Options{Home: home, Name: "builder"}, cfg)
if err != nil {
	return err
}
defer view.Close()
return copyOutput(view.Files)
```

Pass the existing volume directories and guest paths in `cfg.Volumes`. For a fresh image, omit `Name` and provide a cached reference or digest. `podkit.OpenFiles` also accepts a base archive or image with an optional directory disk. Both APIs skip VM creation, commands, guest devices, volume initialization, quota changes and pulls. Mutations fail with `syscall.EROFS`. Named views hold a shared disk lease. Close them before starting, renaming or removing the container. Keep volumes quiescent for a consistent view.

### Move a stopped volume

Close all users of a named volume before streaming `podkit.ExportVolume(ctx, dir, dst)`. Restore it with `podkit.ImportVolume(ctx, newDir, src)` into a new directory. These APIs transfer the data tree, links, regular-file and directory modes and timestamps, guest owners and volume limit. Import reconstructs host inode ownership metadata locally and publishes the directory only after checking the archive end marker. A filesystem that cannot represent an entry can reject the import. Transfer each volume separately from the container's directory disk and pinned base image.

## Control processes

- `vm.Exec(ctx, cmd, stdin)` sends an optional byte slice, closes standard input and waits. It returns `Stdout`, `Stderr`, `ExitCode` and `Signal`. Check the exit code even when the Go error is nil.
- `vm.Spawn(ctx, cmd)` returns a live process with `Stdin`, `Stdout` and `Stderr` streams. Close `Stdin` to send EOF. Use `Signal` to deliver a signal and `Wait` to collect the exit status.
- For a detachable terminal, set `cmd.PTY = true` and give `cmd.DetachID` a unique session name. Call `proc.Resize(cols, rows)` to update the terminal size and `proc.Detach()` to leave it running. Find it with `vm.Sessions()` and reconnect with `vm.Attach(ctx, id, cols, rows, replay)`. Set `replay` to true to keep unread output.

`Process.TreeTasks()` counts the live tasks of that spawn, including descendants that changed session or outlived the original process. `Process.KillTree()` stops them without stopping independently spawned processes. You can call it again after `Wait`.

## Measure resource use

`vm.Usage()` reports cumulative guest CPU time, live task count, resident guest memory, writable layer usage, configured limits and named volume usage by guest path. Compute CPU utilization from differences between samples. Check `VolumeError` before using the volume totals. Sampling walks page tables and can scan volume directory trees.

`Config.ResidentMemoryBytes` sets a VM-wide [resident page budget](runtime.md#resident-memory). Zero disables that budget. `Config.MemoryMiB` remains the separate address-space setting. Set both for workloads that need a larger per-process address space.

## Connect services

With `Config.Network` unset, the SDK gives the VM a private loopback interface. Host access to guest loopback works in this mode. Use `vm.DialGuest(ctx, port)` for TCP or `&http.Client{Transport: vm.HTTPTransport()}` for HTTP.

To expose a [guest service](../examples/service/main.go) to other host programs, call `vm.Publish("tcp", "127.0.0.1:0", 8080)` before `vm.Spawn`. The returned port's `Addr()` reports the assigned host address. Wait for the application to answer before sending work. The host listener can open before the guest service is ready. Use `"udp"` for datagrams. Close the port individually or close the VM to release all mappings.

### Join a local network

To reach containers started with `podkit run`, use the same home and join the built-in `podkit` network explicitly. Add the [network](../network) and [network/local](../network/local) imports to the example above. This function registers `web` with the alias `api` and serves one TCP client.

```go
func ServeOnce(ctx context.Context, home storage.Home) error {
	endpoint, err := local.Join(home, local.DefaultName, "web", "api")
	if err != nil {
		return err
	}
	defer endpoint.Close()

	opts := oci.Options{
		Home: home,
		Args: []string{"nc", "-l", "-s", "0.0.0.0", "-p", "8080", "-e", "/bin/echo", "hello"},
	}
	cfg := podkit.Config{Network: &network.Config{Tunnel: endpoint}}
	vm, cmd, err := oci.Open(ctx, "alpine:3.22", opts, cfg)
	if err != nil {
		return err
	}
	defer vm.Close()

	result, err := vm.Exec(ctx, cmd, nil)
	if err != nil {
		return err
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("nc exited with status %d: %s", result.ExitCode, result.Stderr)
	}
	return nil
}
```

While `ServeOnce(ctx, "./state")` is listening, run `podkit --home ./state run alpine:3.22 nc api 8080` from the same working directory to receive `hello`.

Bind the service to `0.0.0.0` or its assigned IPv4 address so peers can reach it. Close the VM before closing its endpoint to release the address and DNS names. For a custom network, call `local.Create` first. The [network example](../examples/network/main.go) creates two endpoints, starts a server and connects by alias.

For direct outbound access, set `Config.Network` to `&network.Config{Mode: network.Direct}`. The network package also supports SOCKS5 and a [Wisp transport](../network/wisp).

## Integrate with the host

- Register Go handlers in `Config.Commands` to expose executables under `/run/host/bin`. Use `vm.SetCommands` to replace the set. Running commands keep their original handler.
- Add host directories with `Config.Mounts` or manage them at runtime with `vm.Mount` and `vm.Unmount`. Call `vm.Sync` to flush disks and the filesystem. Access guest shared memory through `vm.SHM`.
- Pass extra block devices in `Config.Disks`. Guest paths start at `/dev/vda`. The caller closes these disks. The VM takes ownership of [devices](../device) in `Config.Devices` when opening succeeds.
- Use `vm.DialVsock` and `vm.ListenVsock` for host–guest communication. The [video decoder](../device/video) can serve requests on a vsock listener.

## Save and restore a VM

`vm.Snapshot(ctx)` captures guest tasks at an instruction boundary, including memory, shared pages, file descriptors, pending waits and the filesystem. Call `image.Encode(w)` to write the snapshot. Active Go handlers, open device handles, sockets, secret memory and userfaultfd descriptors or mappings prevent capture. A failed snapshot leaves the VM running.

To restore, decode the saved bytes with [snapshot.Decode](../storage/snapshot) and pass the result to `podkit.Open` through `Config.Restore`. Leave `Platform`, `CPUs` and `MemoryMiB` unset or match the saved values. You can switch between JIT and interpreter execution.

Supply the host mounts and Go handlers again. Provide matching devices and disks in their original order. Each attached disk must implement [`disk.SnapshotDevice`](../storage/disk/snapshot.go) and retain its saved state. See the [snapshot example](../examples/snapshot/main.go) for the full round trip.
