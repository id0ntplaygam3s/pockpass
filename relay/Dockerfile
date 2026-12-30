# pockpass-relay image (PROTOCOL.md §5, §12.2).
#
# Both stages are digest-pinned images published more than two weeks before this
# file was written, so a rebuild reproduces the same toolchain and base layer
# (docs/DECISIONS.md D14). Dependencies are vendored in the repository, so the
# build stage needs no network access at all.

FROM golang:1.25.14-bookworm@sha256:3b4a11519ad929d1e1d261a12cff056f0c85b735253d7d861346b9c6f8b36437 AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY vendor/ vendor/
COPY *.go ./
ENV CGO_ENABLED=0 GOFLAGS=-mod=vendor GOOS=linux GOARCH=amd64
# The relay is a static binary: no libc, no shell in the runtime image.
RUN go build -trimpath -ldflags='-s -w' -o /out/pockpass-relay .

FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2
RUN addgroup -g 10001 -S relay && adduser -u 10001 -S relay -G relay
COPY --from=build /out/pockpass-relay /usr/local/bin/pockpass-relay
USER 10001:10001
EXPOSE 8080
# LISTEN_ADDR is the only value with a default; the extension id and token must be
# supplied by the operator (see .env.example) and the relay refuses invalid ones.
ENV LISTEN_ADDR=0.0.0.0:8080
# The healthcheck runs the relay's own -healthcheck subcommand, so the image needs
# no shell, curl or other tooling (§5.5).
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD ["/usr/local/bin/pockpass-relay", "-healthcheck", "http://127.0.0.1:8080/health"]
ENTRYPOINT ["/usr/local/bin/pockpass-relay"]
