#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REPORT_DIR="${ROOT_DIR}/pipeline/dast/reports"
ZAP_IMAGE="${ZAP_IMAGE:-ghcr.io/zaproxy/zaproxy:stable}"
ZAP_NETWORK="${ZAP_NETWORK:-lab09-net}"
TARGET_URL="${TARGET_URL:-http://lab09-app:8080/}"

mkdir -p "${REPORT_DIR}"
# ZAP runs as an unprivileged user in the container; grant write access only to report dir.
chmod 777 "${REPORT_DIR}"
# Both containers must be on the same Docker network. The -I flag suppresses WARN exits.
set +e
docker run --rm \
  --network "${ZAP_NETWORK}" \
  -v "${ROOT_DIR}/pipeline/dast:/zap/wrk:rw" \
  "${ZAP_IMAGE}" zap-baseline.py \
  -t "${TARGET_URL}" \
  -c zap-baseline.conf \
  -J reports/zap-report.json \
  -r reports/zap-report.html \
  -I
zap_status=$?
set -e

# Baseline return codes 1/2 mean alerts; 3 means the scan itself failed.
if (( zap_status > 2 )); then
  echo "ZAP scanner failed with status ${zap_status}" >&2
  exit "${zap_status}"
fi
if [[ "${ZAP_GATE:-0}" == '1' && "${zap_status}" -ne 0 ]]; then
  exit "${zap_status}"
fi

echo "ZAP reports saved: ${REPORT_DIR}; scanner status: ${zap_status}"
