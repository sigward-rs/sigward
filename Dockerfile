# syntax=docker/dockerfile:1.7
# Multi-stage build for the Sigward control-plane binary (`sigward`: serve | monitor | all | migrate | admin).
# Private keys NEVER enter this container — signing is delegated over UDS or mTLS to `sigward-signer`.

FROM rust:1-bookworm AS builder

WORKDIR /src

# Install build prerequisites for native/C crates (e.g. aws-lc-sys / cmake if needed).
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config \
    cmake \
    clang \
    && rm -rf /var/lib/apt/lists/*

# Copy workspace manifests first for layer caching.
COPY Cargo.toml Cargo.lock ./
COPY config ./config
COPY crates ./crates

# Build the release `sigward` binary and prepare runtime directories owned by non-root UID 65532.
RUN cargo build --release --locked --package sigward-cli --bin sigward \
    && strip /src/target/release/sigward \
    && mkdir -p /runtime-dirs/run/sigward /runtime-dirs/etc/sigward \
    && chmod 0700 /runtime-dirs/run/sigward \
    && chmod 0755 /runtime-dirs/etc/sigward

FROM debian:bookworm-slim AS runtime

LABEL org.opencontainers.image.title="sigward" \
      org.opencontainers.image.description="Sigward self-hosted multi-chain crypto custody control plane" \
      org.opencontainers.image.source="https://github.com/sigward-rs/sigward" \
      org.opencontainers.image.url="https://github.com/sigward-rs/sigward" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 65532 sigward \
    && useradd --uid 65532 --gid 65532 --no-create-home --shell /usr/sbin/nologin sigward

COPY --from=builder --chown=65532:65532 /runtime-dirs/run/sigward /run/sigward
COPY --from=builder --chown=65532:65532 /runtime-dirs/etc/sigward /etc/sigward
COPY --from=builder /src/target/release/sigward /usr/local/bin/sigward
COPY --from=builder /src/config/assets.mainnet.toml /etc/sigward/assets.mainnet.toml
COPY --from=builder /src/config/assets.testnet.toml /etc/sigward/assets.testnet.toml

ENV SIGWARD_NETWORK=testnet \
    SIGWARD_BIND_ADDR=0.0.0.0:8950 \
    SIGWARD_SIGNER_SOCKET=/run/sigward/signer.sock \
    RUST_LOG=info,sigward=info

EXPOSE 8950

USER 65532:65532

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["curl", "-fsS", "http://127.0.0.1:8950/health"]

ENTRYPOINT ["/usr/local/bin/sigward"]
CMD ["all", "--bind", "0.0.0.0:8950"]
