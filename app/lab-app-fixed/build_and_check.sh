#!/usr/bin/env bash
# Creates a local image, upgrades packages inside it, creates/removes one smoke
# container, and runs the existing image scanner/report pipeline.
# Requires explicit approval when run by Codex under AGENTS.md.
set -euo pipefail

CONTEXT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${THESIS_PROJECT_ROOT:-$HOME/thesis}" && pwd)"
BASE_IMAGE="hunggne/lab-app:deps-old-v1"
EXPECTED_BASE_ID="sha256:6d9c5a5ec18e99ad5141cf4396d4509cfd4a32edfaba68c277af8fa310d7c1b1"
FIXED_IMAGE="hunggne/lab-app:deps-fixed-v1"
export PYTHONDONTWRITEBYTECODE=1

ACTUAL_BASE_ID="$(docker image inspect "$BASE_IMAGE" --format '{{.Id}}')"
if [[ "$ACTUAL_BASE_ID" != "$EXPECTED_BASE_ID" ]]; then
    printf 'Base image differs from recorded baseline: %s\n' "$ACTUAL_BASE_ID" >&2
    exit 1
fi
if docker image inspect "$FIXED_IMAGE" >/dev/null 2>&1 && [[ "${ALLOW_REBUILD:-0}" != "1" ]]; then
    printf 'Target tag already exists: %s. Preserve it and choose a new tag.\n' "$FIXED_IMAGE" >&2
    exit 1
fi
if [[ "$(command -v run_image.sh)" != "$PROJECT_ROOT/scripts/run_image.sh" ]]; then
    printf 'run_image.sh does not resolve to the expected project script.\n' >&2
    exit 1
fi

docker build --network "${DOCKER_BUILD_NETWORK:-default}" --pull=false --platform linux/amd64 \
    --build-arg "BASE_IMAGE=$BASE_IMAGE" --tag "$FIXED_IMAGE" "$CONTEXT_DIR"
docker image inspect "$FIXED_IMAGE" \
    --format '{"image_id":{{json .Id}},"tags":{{json .RepoTags}},"created":{{json .Created}},"size":{{json .Size}},"user":{{json .Config.User}}}' \
    > "$CONTEXT_DIR/build-result.json"
docker run --rm --interactive --network none --read-only --user 10001:10001 \
    --cap-drop ALL --security-opt no-new-privileges \
    "$FIXED_IMAGE" python - < "$CONTEXT_DIR/smoke_test.py"
if command -v weasyprint >/dev/null 2>&1; then
    run_image.sh "$FIXED_IMAGE"
else
    printf 'WeasyPrint unavailable: generating JSON/HTML/CSV without PDF.\n'
    RAW_DIR="$PROJECT_ROOT/results/image/raw/trivy"
    RAW_JSON="$RAW_DIR/hunggne_lab-app_deps-fixed-v1.json"
    NORMALIZED_JSON="$PROJECT_ROOT/results/image/normalized/hunggne_lab-app_deps-fixed-v1.normalized.json"
    python3 "$PROJECT_ROOT/scanners/image/scan_image.py" "$FIXED_IMAGE" --result-dir "$RAW_DIR"
    python3 "$PROJECT_ROOT/report_module/generators/scanner_report_image.py" \
        --json "$RAW_JSON" --save-normalized "$NORMALIZED_JSON" \
        --output-dir "$PROJECT_ROOT/reports/image" --no-pdf
fi
