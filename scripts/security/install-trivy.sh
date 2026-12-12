#!/usr/bin/env bash
set -euo pipefail

# Verify the official release archive against a reviewed, committed checksum.
version=0.77.0
case "$(uname -m)" in
  aarch64|arm64)
    architecture=ARM64
    checksum=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595
    ;;
  x86_64)
    architecture=64bit
    checksum=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
    ;;
  *) printf 'Unsupported scanner host architecture\n' >&2; exit 1 ;;
esac
destination="${1:?Pass an installation directory}"
mkdir -p "$destination"
archive="$destination/trivy.tar.gz"
curl --fail --location --retry 3 --output "$archive" \
  "https://github.com/aquasecurity/trivy/releases/download/v${version}/trivy_${version}_Linux-${architecture}.tar.gz"
printf '%s  %s\n' "$checksum" "$archive" | sha256sum --check --strict
tar -xzf "$archive" -C "$destination" trivy
"$destination/trivy" --version
