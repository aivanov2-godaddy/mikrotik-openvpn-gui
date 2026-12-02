ARG VERSION=1.11.0
ARG REVISION=unknown
ARG SOURCE_URL=""

FROM docker.io/library/python:3.15-alpine@sha256:20a82dbc2783112ddb91d1534603f802d222a3e63e593cd002eb2ac534e70211 AS routeros-rootfs

ARG VERSION
ARG REVISION
ARG INSTALL_REDIS=false

WORKDIR /app

COPY scripts/verify_alpine_openssl.py /tmp/verify_alpine_openssl.py

# Pin the Alpine security packages needed to replace vulnerable base-image
# packages. The APKs come from Alpine's signed v3.24/main repositories; pin
# their per-architecture bytes and let apk verify their signatures against the
# pinned base image's trusted keyring. Do not use a mutable repository upgrade.
RUN set -eux; \
    case "$(cat /etc/alpine-release)" in 3.24.*) ;; *) echo 'Unsupported Alpine release' >&2; exit 1 ;; esac; \
    case "$(apk --print-arch)" in \
      aarch64) busybox_sha=eaeb4010d202044699cf0d58dcf4359bc05091d30cc32f1697daa984a7ec1d00; busybox_binsh_sha=532756e34e7416f67a49a95823a37930657edb122b59c43f4c30488558ad52c5; ssl_client_sha=35ae2327d35ec12592ee3e46718dbcb42cac665ec16a1b0b430c331cd4628a97; crypto_sha=98038bb712e8e3e9c89e892760c509c4ae2f48a8052d5a5d10973b69c0379ee2; ssl_sha=48f49e5943321632c10d331fe6b27e4e5340df1573f5ee3a42fbe37b63311dc4; openssl_sha=dc49880d64a0871bee7ec78e316796a714d43b581e34c84d25bce06c086d1c3d ;; \
      x86_64) busybox_sha=5aa726009dd00e4b0f07cc78b8ed7310c02dd628e2cc093cd8d2af577538b88b; busybox_binsh_sha=d07c503fd58968b3246c37a03084f053e58aaa81e7317a89983e603e93c30b8b; ssl_client_sha=4e3079af6bfb7ff406283fca446100744543defdbae4baa61b1787028e4d7739; crypto_sha=4d83ddbbfb98473a7a203abcef0388a1ded210d9e08d9605cc3efb1f5904c817; ssl_sha=f854b75592662f5cf4057386deda2af70b88cf24c688ab516c45bb08039534a4; openssl_sha=c6e17c4f37efd8d7393ee1b674a05dc529acedc1c10c20e3ee81eff682d491a6 ;; \
      *) echo 'Unsupported Alpine architecture' >&2; exit 1 ;; \
    esac; \
    arch="$(apk --print-arch)"; \
    base="https://dl-cdn.alpinelinux.org/alpine/v3.24/main/$arch"; \
    wget -q -O /tmp/busybox.apk "$base/busybox-1.37.0-r32.apk"; \
    wget -q -O /tmp/busybox-binsh.apk "$base/busybox-binsh-1.37.0-r32.apk"; \
    wget -q -O /tmp/ssl_client.apk "$base/ssl_client-1.37.0-r32.apk"; \
    wget -q -O /tmp/libcrypto3.apk "$base/libcrypto3-3.5.10-r0.apk"; \
    wget -q -O /tmp/libssl3.apk "$base/libssl3-3.5.10-r0.apk"; \
    wget -q -O /tmp/openssl.apk "$base/openssl-3.5.10-r0.apk"; \
    echo "$busybox_sha  /tmp/busybox.apk" | sha256sum -c -; \
    echo "$busybox_binsh_sha  /tmp/busybox-binsh.apk" | sha256sum -c -; \
    echo "$ssl_client_sha  /tmp/ssl_client.apk" | sha256sum -c -; \
    echo "$crypto_sha  /tmp/libcrypto3.apk" | sha256sum -c -; \
    echo "$ssl_sha  /tmp/libssl3.apk" | sha256sum -c -; \
    echo "$openssl_sha  /tmp/openssl.apk" | sha256sum -c -; \
    apk add --no-cache --no-network /tmp/busybox.apk /tmp/busybox-binsh.apk /tmp/ssl_client.apk /tmp/libcrypto3.apk /tmp/libssl3.apk /tmp/openssl.apk; \
    python3 /tmp/verify_alpine_openssl.py; \
    rm -f /tmp/busybox.apk /tmp/busybox-binsh.apk /tmp/ssl_client.apk /tmp/libcrypto3.apk /tmp/libssl3.apk /tmp/openssl.apk /tmp/verify_alpine_openssl.py

# Runtime code is part of the immutable image. Production must not mount over /app.
COPY app.py automation.py config.py certificate_lifecycle.py connection_doctor.py diagnostic_bundle.py error_guidance.py event_safety.py exposure_doctor.py favicon.py icons.py integrations.py profile_crypto.py profile_diagnostics.py qr.py routeros.py security.py store.py templates.py telemetry_broker.py telemetry_canary.py telemetry_gateway.py telemetry_socketio_polling.py telemetry_runtime.py telemetry_state.py telemetry_supervisor.py routeros_binary.py ./
COPY asgi.py entrypoint.py requirements-runtime.txt requirements-redis.txt ./
COPY scripts/prune_runtime_build_tools.py /tmp/prune_runtime_build_tools.py
COPY static ./static
COPY LICENSE /usr/share/licenses/mikrotik-openvpn-gui/LICENSE

# Keep the release identity available to the runtime without exposing build or
# runtime environment variables through the unauthenticated readiness route.
RUN printf '%s\n' "$VERSION" > /app/VERSION \
    && printf '%s\n' "$REVISION" > /app/REVISION \
    && python -m pip install --disable-pip-version-check --no-cache-dir --no-compile --target /app/runtime -r /app/requirements-runtime.txt \
    && if [ "$INSTALL_REDIS" = "true" ]; then python -m pip install --disable-pip-version-check --no-cache-dir --no-compile --target /app/runtime -r /app/requirements-redis.txt; fi \
    && python /tmp/prune_runtime_build_tools.py \
    && rm -f /tmp/prune_runtime_build_tools.py

# The application prepares database ownership as root and then drops to UID/GID 65534.
RUN mkdir -p /data \
    && chmod 0700 /data

# RouterOS creates these runtime identity files itself and refuses to start an
# extracted image when they already exist in the root filesystem. Build a clean
# rootfs copy instead of using a recent external Dockerfile frontend.
RUN set -o pipefail \
    && mkdir /rootfs \
    && tar -C / \
        --exclude=./rootfs \
        --exclude=./dev \
        --exclude=./etc/hostname \
        --exclude=./etc/hosts \
        --exclude=./etc/resolv.conf \
        --exclude=./proc \
        --exclude=./run \
        --exclude=./sys \
        -cpf - . \
    | tar -C /rootfs -xpf - \
    && mkdir -p /rootfs/dev /rootfs/proc /rootfs/run /rootfs/sys

FROM scratch

ARG VERSION
ARG REVISION
ARG SOURCE_URL

LABEL org.opencontainers.image.title="MikroTik OpenVPN GUI" \
      org.opencontainers.image.description="A focused OpenVPN control plane for MikroTik RouterOS" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.source="${SOURCE_URL}" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=routeros-rootfs /rootfs/ /

WORKDIR /app

ENV APP_PORT=8080 \
    REDIRECT_PORT=8081 \
    SOCKETIO_ENGINE=asgi \
    DATABASE_PATH=/data/dashboard.sqlite \
    PYTHONPATH=/app/runtime \
    DROP_PRIVILEGES=true \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

VOLUME ["/data"]
EXPOSE 8080 8081
STOPSIGNAL SIGTERM

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD ["wget", "-q", "-T", "2", "-O", "/dev/null", "http://127.0.0.1:8080/readyz"]

CMD ["python3", "-B", "/app/entrypoint.py"]
