# syntax=docker/dockerfile:1.7

FROM rust:1-bookworm AS builder
WORKDIR /app

# Cache dependency compilation
COPY Cargo.toml Cargo.lock* ./
RUN mkdir -p src && echo "fn main() {}" > src/main.rs && echo "" > src/lib.rs \
    && cargo build --release --locked 2>/dev/null || cargo build --release \
    && rm -rf src

# Build the real binary (Askama compiles templates/, rust-embed embeds static/)
COPY migrations ./migrations
COPY static ./static
COPY templates ./templates
COPY src ./src
RUN touch src/main.rs src/lib.rs && cargo build --release --bin pulp-ui

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates tzdata \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 pulpui \
    && useradd --system --uid 10001 --gid pulpui --home-dir /data --create-home pulpui

WORKDIR /data
COPY --from=builder /app/target/release/pulp-ui /usr/local/bin/pulp-ui

ENV BIND_ADDR=0.0.0.0:8080 \
    DATABASE_URL=sqlite:///data/pulp-ui.db?mode=rwc \
    RUST_LOG=pulp_ui=info,tower_http=info

USER 10001:10001
EXPOSE 8080
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/pulp-ui", "--healthcheck"]

ENTRYPOINT ["/usr/local/bin/pulp-ui"]
