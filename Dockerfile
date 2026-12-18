FROM rust:1-slim-bookworm AS builder
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config \
    libssl-dev \
    cmake \
    g++ \
    && rm -rf /var/lib/apt/lists/*

COPY . .
RUN cargo build --release --bin rciam-server

FROM debian:bookworm-slim
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /app/target/release/rciam-server /usr/local/bin/rciam-server
COPY config/default.toml /app/config/default.toml
COPY config/admin-bootstrap.yaml /app/config/bootstrap.d/01-admin-bootstrap.yaml
COPY migrations /app/migrations

EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/rciam-server"]

