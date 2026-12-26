FROM golang:alpine AS builder
WORKDIR /src
COPY main.go .
RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -o /counter main.go

FROM scratch
COPY --from=builder /counter /counter
USER 1000:1000
EXPOSE 8080
ENTRYPOINT ["/counter"]
