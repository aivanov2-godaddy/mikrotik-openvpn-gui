FROM rust:1.94-bookworm AS build

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential ca-certificates cmake perl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY migrations ./migrations
COPY static ./static

RUN cargo build --release --locked

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates openssl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 vpn \
    && useradd --system --uid 10001 --gid vpn --home-dir /data --no-create-home vpn \
    && install -d -o vpn -g vpn /data /app/static

WORKDIR /app
COPY --from=build --chown=vpn:vpn /workspace/target/release/vpn-portal /usr/local/bin/vpn-portal
COPY --chown=vpn:vpn static ./static
COPY --chown=root:root --chmod=0755 docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

ENV LISTEN_ADDR=0.0.0.0:8080
ENV DATABASE_URL=sqlite:///data/portal.sqlite?mode=rwc

EXPOSE 8080 8443
VOLUME ["/data"]
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
