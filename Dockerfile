# Stage 1: Build statically-linked / release binary
FROM rust:bookworm AS builder

WORKDIR /app
COPY Cargo.toml Cargo.lock* ./
COPY crates ./crates

RUN cargo build --release --bin pqwrap

# Stage 2: Minimal runtime container
FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 10001 -m pqwrap

COPY --from=builder /app/target/release/pqwrap /usr/local/bin/pqwrap

USER pqwrap
WORKDIR /data

ENTRYPOINT ["pqwrap"]
CMD ["--help"]
