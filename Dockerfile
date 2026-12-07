# Stage 1: Build
#
# Keep this tag at the MSRV in Cargo.toml / rust-toolchain.toml. `COPY . .`
# below brings the toolchain file into the image, and a toolchain file outranks
# the image's own compiler — so if this tag drifts below the MSRV, rustup
# silently downloads the pinned version on every build and the pin here is
# inert. Matching versions keeps the pin honest and the build offline.
FROM rust:1.99-alpine AS builder

RUN apk add --no-cache musl-dev pkgconfig

WORKDIR /app
COPY . .

# `--features full` (cli, mimalloc, http, jq, otel) — the default feature set is
# `cli` alone, which ships without the HTTP transport and without jq/yq output
# filtering, i.e. without the two capabilities the README and the server card
# advertise. `make release` has always used `full`; the image did not.
RUN cargo build --release --features full

# Stage 2: Runtime
#
# A supported Alpine branch (3.24: until 2028-06-01). An end-of-life branch
# stops receiving fixes, and the Trivy gate in docker.yml then fails the
# release: 5.0.0 was never published because 3.20 still shipped musl 1.2.5-r3.
#
# `apk upgrade` comes first: the `alpine:3.24` image is rebuilt less often than
# the branch receives fixes, so the packages it already holds can lag behind
# the repository. 9.0.0 was never published because the image still held
# busybox 1.37.0-r31 and openssl 3.5.9-r0, both fixed in the 3.24 repository,
# and the Trivy gate refused them.
FROM alpine:3.24

RUN apk upgrade --no-cache \
    && apk add --no-cache ca-certificates openssh-client \
    && adduser -D -h /home/bridge bridge

COPY --from=builder /app/target/release/bridge-mcp /usr/local/bin/
COPY config/config.example.yaml /etc/bridge-mcp/config.example.yaml

USER bridge

ENTRYPOINT ["bridge-mcp"]
