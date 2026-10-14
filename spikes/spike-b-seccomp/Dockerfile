FROM rust:1.90.0-alpine3.22 AS build
RUN apk add --no-cache musl-dev && rustup component add clippy
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo clippy --locked --all-targets -- -D warnings \
    && cargo build --locked --release \
    && readelf -l target/release/spike-b-seccomp > /tmp/elf-headers \
    && ! grep -q INTERP /tmp/elf-headers

# Build once, inject the very same static binary into both plain test images.
FROM scratch AS artifact
COPY --from=build /build/target/release/spike-b-seccomp /spike-b
