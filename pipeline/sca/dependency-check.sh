#!/usr/bin/env bash
set -euo pipefail

# Execute the same CLI locally (Mac) and on the GitHub-hosted Linux runner.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DC_IMAGE="${DC_IMAGE:-owasp/dependency-check:13.0.0}"
DC_FAIL_ON_CVSS="${DC_FAIL_ON_CVSS:-11.0}" # audit: CVSS cannot exceed 10
DATA_DIR="${DC_DATA_DIR:-${ROOT_DIR}/.dc-data}"
OUTPUT_DIR="${ROOT_DIR}/pipeline/sca"

if [[ -z "${NVD_API_KEY:-}" ]]; then
  echo 'Missing NVD_API_KEY; set the GitHub Actions secret NVD_API_KEY or export locally.' >&2
  exit 2
fi

mkdir -p "${DATA_DIR}" "${OUTPUT_DIR}"

docker run --rm \
  --user "$(id -u):$(id -g)" \
  --volume "${ROOT_DIR}:/src:ro" \
  --volume "${DATA_DIR}:/usr/share/dependency-check/data:rw" \
  --volume "${OUTPUT_DIR}:/report:rw" \
  "${DC_IMAGE}" \
  --project lab09-flask \
  --scan /src/app \
  --format JSON \
  --out /report \
  --data /usr/share/dependency-check/data \
  --enableExperimental \
  --failOnCVSS "${DC_FAIL_ON_CVSS}" \
  --nvdApiKey "${NVD_API_KEY}"

[[ -s "${OUTPUT_DIR}/dependency-check-report.json" ]] || {
  echo 'Dependency-Check JSON was not produced.' >&2
  exit 1
}
echo "SCA JSON saved: ${OUTPUT_DIR}/dependency-check-report.json"
