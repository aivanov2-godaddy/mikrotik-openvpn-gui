ARG PORTAL_RUNTIME_BASE=docker.io/library/ubuntu@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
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
    && cargo auditable build --release --locked \
    && objcopy --dump-section .dep-v0=/tmp/dependencies.before target/release/vpn-portal \
    && strip --strip-all --keep-section=.dep-v0 target/release/vpn-portal \
    && objcopy --dump-section .dep-v0=/tmp/dependencies.after target/release/vpn-portal \
    && cmp /tmp/dependencies.before /tmp/dependencies.after \
    && test -s /tmp/dependencies.after \
    && rm /tmp/dependencies.before /tmp/dependencies.after

# Static-only UI releases: retain the accepted executable and runtime.
FROM ghcr.io/aivanov2-godaddy/mikrotik-openvpn-gui@sha256:f06dbb03a9dff2d8f9c02ea95cb8e0002a3f8166084bb80feb5d1a382ffc2683 AS health-static
COPY --chown=root:root static /app/static
USER 10001:10001
RUN test ! -w /app/static && test ! -w /app/static/index.html && test ! -w /app/static/health-icons.css

FROM ghcr.io/aivanov2-godaddy/mikrotik-openvpn-gui@sha256:6523033a1f61129bd3e175594d43c7ba5162d1b2818611858266f061c5e7510a AS motion-static
COPY --chown=root:root static /app/static
USER 10001:10001
RUN test ! -w /app/static && test ! -w /app/static/index.html && test ! -w /app/static/theme.js

FROM ${PORTAL_RUNTIME_BASE} AS runtime
ARG PORTAL_RUNTIME_BASE
ARG PORTAL_REUSE_RUNTIME=0
USER 0:0

# RouterOS writes /etc/hostname during init after applying the image user.
RUN if [ "$PORTAL_REUSE_RUNTIME" = 1 ]; then \
        test "$PORTAL_RUNTIME_BASE" = 'ghcr.io/aivanov2-godaddy/mikrotik-openvpn-gui@sha256:5040c9dc1b7718630bd71ba436ccfe50fb42b8c2d2f9bfec26335e152bc8e8f9' \
        && test "$(id -u vpn)" = 10001 && test "$(id -g vpn)" = 10001 \
        && test "$(stat -c %u /data)" = 10001 \
        && test "$(stat -c %u /etc/hostname)" = 10001 \
        && test "$(stat -c %u /app/static)" = 0 \
        && test "$(stat -c %u /usr/local/bin/vpn-portal)" = 0; \
    elif [ "$PORTAL_REUSE_RUNTIME" = 0 ] && [ "$PORTAL_RUNTIME_BASE" = 'docker.io/library/ubuntu@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09' ]; then \
        apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates openssl \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libc6)" ge 2.39-0ubuntu8.14 \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libc-bin)" ge 2.39-0ubuntu8.14 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 vpn \
    && useradd --system --uid 10001 --gid vpn --home-dir /data --no-create-home vpn \
    && install -d -o vpn -g vpn -m 0700 /data \
    && install -d -o root -g root -m 0755 /app/static \
    && install -o vpn -g vpn -m 0644 /dev/null /etc/hostname \
    && find / -xdev -type f -perm /6000 -exec chmod a-s '{}' +; \
    else exit 1; fi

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
    && test -z "$(command -v dpkg-source)" \
    && test ! -e /usr/bin/dpkg-source && test ! -L /usr/bin/dpkg-source \
    && test ! -e /usr/share/perl5/Dpkg && test ! -L /usr/share/perl5/Dpkg \
    && test -w /data
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
