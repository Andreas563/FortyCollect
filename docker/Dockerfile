# FortyCollect for Docker: the web UI and the server, nothing else (no shell,
# no package manager, not root).
FROM node:22-bookworm-slim AS ui
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY index.html tsconfig.json vite.config.ts ./
COPY public public
COPY src src
RUN npm run build

FROM rust:1-bookworm AS server
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY src-tauri src-tauri
RUN --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,target=/src/target \
    cargo build --release --locked -p forty-server && cp target/release/forty-server /forty-server && mkdir -p /data

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=server /forty-server /forty-server
COPY --from=server --chown=65532:65532 /data /data
COPY --from=ui /src/dist /app/ui
ENV FORTY_LISTEN=0.0.0.0:8088
VOLUME /data
USER 65532:65532
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s CMD ["/forty-server", "health"]
ENTRYPOINT ["/forty-server"]
