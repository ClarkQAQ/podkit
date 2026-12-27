<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
    <img src="docs/assets/logo.svg" width="360" alt="PodKit">
  </picture>
</p>

<p align="center"><strong>在终端或 Go 应用中运行 OCI 容器。</strong></p>

<p align="center">
  <a href="docs/cli.md">命令行指南</a> ·
  <a href="docs/sdk.md">Go SDK</a> ·
  <a href="examples/README.md">示例</a> ·
  <a href="README.md">English</a>
</p>

PodKit 是用 Go 编写的无守护进程容器运行时。它能在同一个 Go 进程内同时运行 Linux arm64 和 amd64 容器。你可以从命令行启动数据库，也可以给每个 Go 测试创建独立的 Linux 环境，无需安装 Docker 或启动 Linux 内核。

命令行和 SDK 共用镜像缓存。每个容器都有独立的可写文件系统、进程表和网络栈。

## 快速开始

使用 **Go 1.27.5 或更高版本**，在仓库根目录构建。以下命令适用于 POSIX Shell。

```sh
CGO_ENABLED=0 go build -o podkit ./cmd/podkit
./podkit run alpine:3.22 echo meow
```

首次运行会拉取 Alpine 并输出 `meow`。再次运行时，加上 `--pull never` 就只使用本地缓存。

```sh
./podkit run --pull never alpine:3.22 uname -sm
# Linux aarch64 / Linux x86_64
```

镜像、容器和网络默认保存在 `~/.podkit`。在子命令前加上 [`--home ./state`](docs/cli.md#choose-where-data-lives)，就能把它们统一放在项目目录下。

## 构建镜像并运行 Compose 项目

在 Linux 容器里编译 Go API，用 Nginx 转发请求，让 Redis 在独立的后端网络里保存访问次数。[计数器示例](examples/compose/README.md)使用命名卷持久化数据。

```sh
./podkit build -t counter:dev examples/compose/api
./podkit compose -p counter -f examples/compose/compose.yaml up -d
curl --retry 5 --retry-all-errors -fsS http://127.0.0.1:8080/
./podkit compose -p counter -f examples/compose/compose.yaml down
```

可以跳过第一步。缺少本地镜像时，Compose 会从源码目录构建。修改源码后，用 [`up -d --build`](docs/build-compose.md) 重新构建并应用变更。

## 让两个容器互通

在后台启动 Redis，等它返回 `PONG` 后，用 `exec` 写入一个键，再从另一个容器读取。内置的 `podkit` 网络可以直接解析容器名 `db`，无需向宿主机发布端口。

```sh
./podkit run -d --name db redis:7-alpine
for attempt in 1 2 3 4 5; do
  ./podkit exec db redis-cli PING 2>/dev/null && break
  sleep 1
done

./podkit exec db redis-cli SET greeting meow
./podkit run redis:7-alpine redis-cli -h db GET greeting
# meow
```

每个后台容器由独立的宿主进程运行。执行 `./podkit exec -it db sh` 可以打开容器内的 Shell。命名容器重启后仍使用原来的写入层、启动配置和镜像摘要。

```sh
./podkit stop db
./podkit start -d db
./podkit ps
```

用完后，停止并删除容器及其写入层。Redis 镜像会保留在本地缓存中。

```sh
./podkit stop db
./podkit rm db
```

## 通过 Go 运行命令

将下面的程序保存为仓库根目录下的 `demo/main.go`。`oci.Pull` 会先检查本地缓存，缺少镜像时拉取 Alpine。程序随后加载镜像，在容器内执行 Shell 命令。

```go
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/ClarkQAQ/podkit"
	"github.com/ClarkQAQ/podkit/oci"
)

func main() {
	if err := run(context.Background()); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context) error {
	image, err := oci.Pull(ctx, "alpine:3.22", oci.Options{})
	if err != nil {
		return err
	}
	defer image.Close()

	vm, err := podkit.Open(ctx, podkit.Config{Image: image})
	if err != nil {
		return err
	}
	defer vm.Close()

	cmd := vm.Entrypoint("sh", "-c", "uname -sm && echo meow")
	result, err := vm.Exec(ctx, cmd, nil)
	if err != nil {
		return err
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("guest exited with status %d: %s", result.ExitCode, result.Stderr)
	}
	fmt.Print(string(result.Stdout))
	return nil
}
```

在仓库根目录运行。如果要在自己的 Go 模块中使用 PodKit，请参考[独立模块示例](examples/README.md#try-an-example-in-a-separate-module)。

```sh
CGO_ENABLED=0 go run ./demo
# Linux aarch64 / Linux x86_64
# meow
```

## 兼容性

PodKit 可为 macOS、Linux 和 Windows 的 arm64 与 amd64 架构构建。多平台镜像默认跟随宿主架构，也可以对每个容器指定 `--platform linux/arm64` 或 `--platform linux/amd64`。两种客体均支持原生 JIT 和多核并行，可用 `--cpus 1` 限定为单核。运行时实现了部分 Linux 用户态 ABI。依赖 Linux 命名空间或其他尚未实现的内核功能的程序可能无法运行。详见[运行原理](docs/runtime.md)和[双架构测试方法](docs/build.md)。

## 文档

- [命令行指南](docs/cli.md) — 管理容器、发布 TCP 和 UDP 端口、跨主机迁移镜像。
- [镜像构建与 Compose](docs/build-compose.md) — 构建镜像、更新服务和管理项目卷。
- [Go SDK](docs/sdk.md) — 运行进程、连接服务、挂载文件和保存快照。
- [可运行示例](examples/README.md) — 体验持久化、本地组网和离线镜像。
- [构建与测试](docs/build.md) · [性能测试](tools/perf/README.md) · [第三方声明](docs/third-party.md)

## 许可证

[MIT](LICENSE)
