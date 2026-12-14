#!/bin/sh
set -eu
umask 077
ulimit -c 0

if [ -n "${TLS_ENCRYPTED_KEY_FILE:-}" ]; then
    : "${TLS_CERT_FILE:?TLS_CERT_FILE is required with TLS_ENCRYPTED_KEY_FILE}"
    : "${TLS_KEY_PASSWORD_FILE:?TLS_KEY_PASSWORD_FILE is required with TLS_ENCRYPTED_KEY_FILE}"

    runtime_key="$(mktemp /dev/shm/vpn-portal-tls.XXXXXX)"
    chmod 0600 "$runtime_key"
    if ! openssl pkey \
        -in "$TLS_ENCRYPTED_KEY_FILE" \
        -passin "file:$TLS_KEY_PASSWORD_FILE" \
        -out "$runtime_key" 2>/dev/null; then
        rm -f "$runtime_key"
        echo "Unable to decrypt the configured TLS private key" >&2
        exit 1
    fi

    export TLS_KEY_FILE="$runtime_key"
fi

exec /usr/local/bin/vpn-portal
