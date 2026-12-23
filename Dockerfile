FROM node:24-bookworm-slim AS admin
WORKDIR /ui
COPY ui/package*.json ./
RUN npm ci --no-audit --no-fund
COPY ui/ ./
# The console bundles its change log from comparison.md.
COPY comparison.md /comparison.md
RUN npm run build

FROM rust:1.90-bookworm AS control
WORKDIR /build
# Build dependencies in their own layer so source edits do not recompile every crate.
COPY Cargo.* ./
RUN mkdir -p src/bin && echo 'fn main() {}' > src/main.rs && cp src/main.rs src/bin/arcsyn-agent.rs \
    && cargo build --release --locked --bin arcsyn \
    && rm -rf src target/release/deps/arcsyn* target/release/arcsyn* target/release/.fingerprint/arcsyn-*
COPY src ./src
COPY migrations ./migrations
RUN touch src/main.rs && cargo build --release --locked --bin arcsyn

# Agent image for lab enrollment and tunnel tests. Runs unprivileged unless a tunnel needs NET_ADMIN.
FROM rust:1.90-bookworm AS agent-build
WORKDIR /build
COPY Cargo.* ./
COPY src ./src
COPY migrations ./migrations
RUN cargo build --release --locked --features agent --bin arcsyn-agent

FROM debian:bookworm-slim AS agent
# ip and wg apply tunnel configuration, nft enforces access rules; ping is for lab checks.
RUN apt-get update \
    && apt-get install -y --no-install-recommends iproute2 wireguard-tools nftables iputils-ping ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    # A copy without file capabilities: no-new-privileges refuses to run the original,
    # and unprivileged ICMP sockets work without it.
    && cp /usr/bin/ping /usr/local/bin/ping \
    && mkdir /state && chown 10001:10001 /state
COPY --from=agent-build /build/target/release/arcsyn-agent /usr/local/bin/arcsyn-agent
USER 10001:10001
ENV ARCSYN_AGENT_DIR=/state
ENTRYPOINT ["arcsyn-agent"]

# The registry. Keep this stage last: it is the default build target.
FROM debian:bookworm-slim
WORKDIR /app
COPY --from=control /build/target/release/arcsyn /app/arcsyn
COPY --from=admin /ui/dist /app/ui/dist
USER 10001:10001
ENV BIND=0.0.0.0:8080
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/app/arcsyn", "healthcheck"]
ENTRYPOINT ["/app/arcsyn"]
