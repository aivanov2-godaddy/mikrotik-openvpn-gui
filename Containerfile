ARG VERSION=1.11.0
ARG REVISION=unknown
ARG SOURCE_URL=""

FROM docker.io/library/python:3.15-alpine@sha256:20a82dbc2783112ddb91d1534603f802d222a3e63e593cd002eb2ac534e70211 AS routeros-rootfs

ARG VERSION
ARG REVISION
ARG INSTALL_REDIS=false

WORKDIR /app

COPY scripts/verify_alpine_openssl.py /tmp/verify_alpine_openssl.py

# The pinned Python base currently carries OpenSSL 3.5.9-r0. Alpine's
# 3.5.9-r2 packages backport the fix for CVE-2026-124709. Pin both the
# architecture-specific bytes and Alpine's package signatures; do not make
# a mutable repository upgrade part of the image build.
RUN set -eux; \
    case "$(cat /etc/alpine-release)" in 3.24.*) ;; *) echo 'Unsupported Alpine release' >&2; exit 1 ;; esac; \
    case "$(apk --print-arch)" in \
      aarch64) crypto_sha=80d6fd375a428a828742f094ef2211adc0fb1d7307fbb70ffb3e8064782bbc6a; ssl_sha=0c9b58b12c5f26c0b59cae1c1d88b2c8357d0c327abf1769647147ab2109a269 ;; \
      x86_64) crypto_sha=aeefa2c86329553f6303cec6eeff7a36fd4045828ad94116d6a0cbf1e3d1fef5; ssl_sha=d7650314d10804e342c36b73f7258c3420376933689ebe985a65627767666daa ;; \
      *) echo 'Unsupported Alpine architecture' >&2; exit 1 ;; \
    esac; \
    arch="$(apk --print-arch)"; \
    base="https://dl-cdn.alpinelinux.org/alpine/v3.24/main/$arch"; \
    wget -q -O /tmp/libcrypto3.apk "$base/libcrypto3-3.5.9-r2.apk"; \
    wget -q -O /tmp/libssl3.apk "$base/libssl3-3.5.9-r2.apk"; \
    echo "$crypto_sha  /tmp/libcrypto3.apk" | sha256sum -c -; \
    echo "$ssl_sha  /tmp/libssl3.apk" | sha256sum -c -; \
    apk add --no-cache --no-network /tmp/libcrypto3.apk /tmp/libssl3.apk; \
    python3 /tmp/verify_alpine_openssl.py; \
    rm -f /tmp/libcrypto3.apk /tmp/libssl3.apk /tmp/verify_alpine_openssl.py

# Runtime code is part of the immutable image. Production must not mount over /app.
COPY app.py automation.py config.py certificate_lifecycle.py connection_doctor.py diagnostic_bundle.py error_guidance.py event_safety.py exposure_doctor.py favicon.py icons.py integrations.py profile_diagnostics.py qr.py routeros.py security.py store.py templates.py telemetry_broker.py telemetry_canary.py telemetry_gateway.py telemetry_socketio_polling.py telemetry_runtime.py telemetry_state.py telemetry_supervisor.py routeros_binary.py ./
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
