# rust:1.83-slim cannot parse edition2024 transitive crates from crates.io (e.g. idna_adapter 1.2.2, tokio 1.55.0)
FROM rust:slim-bookworm AS builder

WORKDIR /build

# Cache dependencies separately from application source
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src \
    && echo 'fn main() {}' > src/main.rs \
    && cargo build --release \
    && rm -rf src target/release/sandguard-proxy target/release/deps/sandguard_proxy*

# Build the actual sandguard-proxy binary (invalidate cached dummy fingerprint and mtime)
COPY src ./src
RUN rm -rf target/release/.fingerprint/sandguard-proxy* target/release/sandguard-proxy target/release/deps/sandguard_proxy* \
    && touch src/main.rs \
    && cargo build --release

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --from=builder /build/target/release/sandguard-proxy /usr/local/bin/sandguard-proxy
COPY policy.yaml /app/policy.yaml

EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/sandguard-proxy"]
