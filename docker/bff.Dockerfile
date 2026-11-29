FROM rust:1-slim-bookworm AS builder
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config \
    libssl-dev \
    cmake \
    g++ \
    && rm -rf /var/lib/apt/lists/*

COPY . .
RUN cargo build --release --bin rciam-bff

FROM debian:bookworm-slim
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /app/target/release/rciam-bff /usr/local/bin/rciam-bff
COPY ui /app/ui

EXPOSE 3000
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/rciam-bff"]

