FROM node:24-bookworm-slim AS admin
WORKDIR /ui
COPY ui/package*.json ./
RUN npm ci --no-audit --no-fund
COPY ui/ ./
RUN npm run build

FROM rust:1.90-bookworm AS control
WORKDIR /build
# Build dependencies in their own layer so source edits do not recompile every crate.
COPY Cargo.* ./
RUN mkdir -p src/bin && echo 'fn main() {}' > src/main.rs && cp src/main.rs src/bin/mesh-agent.rs \
    && cargo build --release --locked --bin mesh-control \
    && rm -rf src target/release/deps/mesh_control* target/release/mesh-control* target/release/.fingerprint/mesh-control-*
COPY src ./src
COPY migrations ./migrations
RUN touch src/main.rs && cargo build --release --locked --bin mesh-control

# Optional agent image for lab enrollment tests: docker compose --profile agent run --rm agent --help
FROM rust:1.90-bookworm AS agent-build
WORKDIR /build
COPY Cargo.* ./
COPY src ./src
COPY migrations ./migrations
RUN cargo build --release --locked --features agent --bin mesh-agent

FROM debian:bookworm-slim AS agent
RUN mkdir /state && chown 10001:10001 /state
COPY --from=agent-build /build/target/release/mesh-agent /usr/local/bin/mesh-agent
USER 10001:10001
ENV MESH_AGENT_DIR=/state
ENTRYPOINT ["mesh-agent"]

# The registry. Keep this stage last: it is the default build target.
FROM debian:bookworm-slim
WORKDIR /app
COPY --from=control /build/target/release/mesh-control /app/mesh-control
COPY --from=admin /ui/dist /app/ui/dist
USER 10001:10001
ENV BIND=0.0.0.0:8080
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/app/mesh-control", "healthcheck"]
ENTRYPOINT ["/app/mesh-control"]
