FROM rust:1.94-bookworm@sha256:6ae102bdbf528294bc79ad6e1fae682f6f7c2a6e6621506ba959f9685b308a55 AS build

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential ca-certificates cmake perl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY migrations ./migrations
COPY static ./static

RUN cargo install cargo-auditable --version 0.7.8 --locked \
    && cargo auditable build --release --locked

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS runtime

# RouterOS writes /etc/hostname during init after applying the image user.
RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends ca-certificates openssl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 vpn \
    && useradd --system --uid 10001 --gid vpn --home-dir /data --no-create-home vpn \
    && install -d -o vpn -g vpn -m 0700 /data \
    && install -d -o root -g root -m 0755 /app/static \
    && install -o vpn -g vpn -m 0644 /dev/null /etc/hostname \
    && find / -xdev -type f -perm /6000 -exec chmod a-s '{}' +

WORKDIR /app
COPY --from=build --chown=root:root /workspace/target/release/vpn-portal /usr/local/bin/vpn-portal
COPY --chown=root:root static ./static
COPY --chown=root:root --chmod=0755 docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

ENV LISTEN_ADDR=0.0.0.0:8080
ENV DATABASE_URL=sqlite:///data/portal.sqlite?mode=rwc

EXPOSE 8080 8443
VOLUME ["/data"]
USER 10001:10001
# Enforce the application-user boundary in every candidate image build.
RUN test ! -w /usr/local/bin/vpn-portal \
    && test ! -w /usr/local/bin \
    && test ! -w /usr/local/bin/docker-entrypoint.sh \
    && test ! -w /app \
    && test ! -w /app/static \
    && test ! -w /app/static/index.html \
    && test ! -w /app/static/app.js \
    && test ! -w /app/static/styles.css \
    && test ! -w /app/static/openvpn-logo.svg \
    && test -w /data
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
