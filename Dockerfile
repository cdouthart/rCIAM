# syntax=docker/dockerfile:1
FROM rust:1-slim-bookworm AS chef
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config \
    libssl-dev \
    cmake \
    g++ \
    && rm -rf /var/lib/apt/lists/*

# Pre-build workspace dependencies in an isolated cached layer
FROM chef AS deps
COPY Cargo.toml Cargo.lock ./
COPY crates/jwt/Cargo.toml crates/jwt/Cargo.toml
COPY crates/domain/Cargo.toml crates/domain/Cargo.toml
COPY crates/application/Cargo.toml crates/application/Cargo.toml
COPY crates/adapters-inbound/Cargo.toml crates/adapters-inbound/Cargo.toml
COPY crates/adapters-outbound/Cargo.toml crates/adapters-outbound/Cargo.toml
COPY crates/client/Cargo.toml crates/client/Cargo.toml
COPY apps/server/Cargo.toml apps/server/Cargo.toml
COPY apps/bff/Cargo.toml apps/bff/Cargo.toml
COPY apps/mcp/Cargo.toml apps/mcp/Cargo.toml
COPY apps/cli/Cargo.toml apps/cli/Cargo.toml

RUN mkdir -p \
      crates/jwt/src \
      crates/domain/src \
      crates/application/src \
      crates/adapters-inbound/src \
      crates/adapters-outbound/src \
      crates/client/src \
      apps/server/src \
      apps/bff/src \
      apps/mcp/src \
      apps/cli/src \
    && printf 'pub fn _stub() {}\n' > crates/jwt/src/lib.rs \
    && printf 'pub fn _stub() {}\n' > crates/domain/src/lib.rs \
    && printf 'pub fn _stub() {}\n' > crates/application/src/lib.rs \
    && printf 'pub fn _stub() {}\n' > crates/adapters-inbound/src/lib.rs \
    && printf 'pub fn _stub() {}\n' > crates/adapters-outbound/src/lib.rs \
    && printf 'pub fn _stub() {}\n' > crates/client/src/lib.rs \
    && printf 'fn main() {}\n' > apps/server/src/main.rs \
    && printf 'fn main() {}\n' > apps/bff/src/main.rs \
    && printf 'fn main() {}\n' > apps/mcp/src/main.rs \
    && printf 'fn main() {}\n' > apps/cli/src/main.rs \
    && cargo build --release --locked --bin rciam-server \
    && rm -rf crates apps \
      target/release/.fingerprint/rciam-* \
      target/release/build/rciam-* \
      target/release/deps/librciam_* \
      target/release/deps/rciam_* \
      target/release/deps/rciam-* \
      target/release/rciam \
      target/release/rciam-*

FROM deps AS builder
COPY crates crates
COPY apps apps
COPY migrations migrations
RUN cargo build --release --locked --bin rciam-server

FROM debian:bookworm-slim AS runtime
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /app/config/bootstrap.d

COPY --from=builder /app/target/release/rciam-server /usr/local/bin/rciam-server
COPY config/default.toml /app/config/default.toml
COPY migrations /app/migrations

EXPOSE 8080
USER 65532:65532
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["curl", "--fail", "--silent", "--show-error", "http://127.0.0.1:8080/healthz"]
ENTRYPOINT ["/usr/local/bin/rciam-server"]
