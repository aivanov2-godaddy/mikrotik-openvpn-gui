#!/usr/bin/env bash
set -euo pipefail

image="${1:?Pass an image reference}"
subject="${2:?Pass portal or redis}"
output="${3:?Pass a report directory}"
source="${4:-remote}"
expected_config="${5:?Pass the independently resolved image config digest}"
mkdir -p "$output"
trivy image --no-progress --platform linux/arm64 --image-src "$source" \
  --scanners vuln --pkg-types os,library --list-all-pkgs --exit-on-eol 1 \
  --format json --output "$output/$subject.trivy.json" "$image"
trivy convert --scanners vuln --format cyclonedx \
  --output "$output/$subject.cdx.json" "$output/$subject.trivy.json"
python3 scripts/security/check-report.py "$subject" "$output/$subject.trivy.json" \
  --expected-config "$expected_config" --output "$output/$subject.policy.json"
