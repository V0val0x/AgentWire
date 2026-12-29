# syntax=docker/dockerfile:1

FROM rust:1-slim-bookworm AS builder

WORKDIR /app

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY examples ./examples

RUN cargo build --release --locked --bin agentwire

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home --home-dir /home/agentwire agentwire

COPY --from=builder /app/target/release/agentwire /usr/local/bin/agentwire

USER agentwire
WORKDIR /home/agentwire

ENTRYPOINT ["/usr/local/bin/agentwire"]
CMD ["mcp-proxy", "--hydrate"]
