# A counter on two networks

Nginx publishes the only host port. It forwards requests to a Go API on `frontend`. The API also joins `backend` and increments a Redis key on each request. Redis uses an append-only file on the `counters` volume.

Build the [PodKit CLI](../../docs/cli.md) in the repository root, then run these commands from that directory.

```sh
cd examples/compose
../../podkit compose -p counter up -d --build
../../podkit compose -p counter ps
curl --retry 5 --retry-all-errors -fsS http://127.0.0.1:8080/
# Visits: 1
curl -fsS http://127.0.0.1:8080/
# Visits: 2
../../podkit compose -p counter exec -T redis redis-cli GET visits
# 2
```

Set `WEB_PORT` before starting to use a different host port. The first build compiles the Go standard library inside the guest. The [Dockerfile](api/Dockerfile) keeps the compiler cache across builds and copies only the executable into `scratch`.

Edit [main.go](api/main.go), then rebuild the API and check the logs.

```sh
../../podkit compose -p counter up -d --build api
../../podkit compose -p counter logs api web
```

Recreate the project to check persistence. The count continues from the previous value.

```sh
../../podkit compose -p counter down
../../podkit compose -p counter up -d
curl --retry 5 --retry-all-errors -fsS http://127.0.0.1:8080/
# Visits: 3
```

Use `../../podkit compose -p counter down -v` to remove the project and delete its counter data. See [Build and Compose](../../docs/build-compose.md) for the supported syntax and cache controls.
