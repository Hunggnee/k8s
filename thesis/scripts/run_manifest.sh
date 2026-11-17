#!/usr/bin/env bash

# ==============================================================================
# run_manifest.sh
#
# Pipeline Manifest chuẩn hóa giống Image:
#
#   ./run_manifest.sh
#       -> quét toàn bộ manifests/
#
#   ./run_manifest.sh manifests/privileged-pod.yaml
#       -> chỉ quét 1 Manifest
#
# Flow:
#   run_manifest.sh [manifest]
#        -> scan_manifest.py [manifest]
#        -> results/manifest/<session>/raw/<tool>/...json
#        -> report_manifest.py [manifest]
#        -> reports/manifest/<session>/<manifest>_report.pdf
#
# Không có tham số: giữ nguyên output tổng hợp manifest_report.*
# Có tham số: output JSON/report riêng theo tên Manifest.
# ===============================================================================

set -u
SESSION_COMMAND=("$0" "$@")

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"

SCANNER="$PROJECT_ROOT/scanners/scan_manifest.py"
REPORTER="$PROJECT_ROOT/report_module/generators/report_manifest.py"
NORMALIZER="$PROJECT_ROOT/report_module/normalize/normalize_manifest.py"
MANIFEST_DIR="$PROJECT_ROOT/manifests"

RED=''; GREEN=''; YELLOW=''; BLUE=''; NC=''
if [[ -t 1 ]]; then
    RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; NC='\033[0m'
fi

error() { echo -e "${RED}[ERROR]${NC} $*" >&2; }
ok()    { echo -e "${GREEN}[ OK ]${NC} $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC} $*"; }

usage() {
    cat <<USAGE
Sử dụng:
  $(basename "$0")
      Quét toàn bộ Manifest trong manifests/

  $(basename "$0") <manifest.yaml|manifest.yml>
      Chỉ quét Manifest được chỉ định.
      Có thể truyền đường dẫn đầy đủ hoặc tên file nằm trong manifests/.

Ví dụ:
  $(basename "$0")
  $(basename "$0") manifests/privileged-pod.yaml
  $(basename "$0") privileged-pod.yaml
USAGE
}

if [[ $# -gt 1 ]]; then
    error "Chỉ nhận tối đa 1 Manifest làm tham số."
    usage
    exit 2
fi

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    usage
    exit 0
fi

if ! command -v python3 >/dev/null 2>&1; then
    error "Không tìm thấy python3."
    exit 1
fi

source "$PROJECT_ROOT/scripts/session.sh"
session_start "$PROJECT_ROOT" "manifest" || exit 1
NORMALIZED_DIR="$THESIS_RESULTS_DIR/normalized"
RESULT_DIR="$THESIS_RESULTS_DIR/raw"
OUTPUT_DIR="$THESIS_REPORTS_DIR"

if [[ ! -f "$SCANNER" ]]; then
    error "Không tìm thấy scanner: $SCANNER"
    exit 1
fi

if [[ ! -f "$REPORTER" ]]; then
    error "Không tìm thấy report module: $REPORTER"
    exit 1
fi

[[ -f "$NORMALIZER" ]] || { error "Không thấy normalizer: $NORMALIZER"; exit 1; }
mkdir -p "$RESULT_DIR" "$OUTPUT_DIR" "$NORMALIZED_DIR"

MANIFEST_ARG=""
MODE="ALL"

if [[ $# -eq 1 ]]; then
    MODE="SINGLE"
    INPUT="$1"

    # Cho phép: ./run_manifest.sh privileged-pod.yaml
    if [[ -f "$INPUT" ]]; then
        MANIFEST_ARG="$(realpath "$INPUT")"
    elif [[ -f "$MANIFEST_DIR/$INPUT" ]]; then
        MANIFEST_ARG="$(realpath "$MANIFEST_DIR/$INPUT")"
    else
        error "Không tìm thấy Manifest: $INPUT"
        exit 1
    fi

    case "${MANIFEST_ARG,,}" in
        *.yaml|*.yml) ;;
        *)
            error "Đối tượng phải là file .yaml hoặc .yml: $MANIFEST_ARG"
            exit 1
            ;;
    esac
fi

echo
echo "======================================================================"
echo " Kubernetes Manifest Security Pipeline"
echo "======================================================================"
echo "Project root : $PROJECT_ROOT"
if [[ "$MODE" == "SINGLE" ]]; then
    echo "Target       : $MANIFEST_ARG"
else
    echo "Target       : $MANIFEST_DIR/*.yaml + *.yml"
fi
echo "Scanner      : $SCANNER"
echo "Reporter     : $REPORTER"
echo "======================================================================"

# ------------------------------------------------------------------------------
# 1. Scan
# ------------------------------------------------------------------------------
echo
echo "[1/2] SCAN MANIFEST"

if [[ "$MODE" == "SINGLE" ]]; then
    python3 "$SCANNER" "$MANIFEST_ARG" --result-dir "$RESULT_DIR"
else
    python3 "$SCANNER" --manifest-dir "$MANIFEST_DIR" --result-dir "$RESULT_DIR"
fi

SCAN_EXIT=$?
if [[ $SCAN_EXIT -ne 0 && $SCAN_EXIT -ne 3 ]]; then
    error "scan_manifest.py thất bại (exit code: $SCAN_EXIT)."
    exit "$SCAN_EXIT"
fi

ok "Scan hoàn tất."

# ------------------------------------------------------------------------------
# 2. Kiểm tra JSON và sinh report
# ------------------------------------------------------------------------------
echo
echo "[2/2] SINH REPORT"

if [[ "$MODE" == "SINGLE" ]]; then
    STEM="$(basename "$MANIFEST_ARG")"
    STEM="${STEM%.*}"

    KUBESEC_JSON="$RESULT_DIR/kubesec/${STEM}-kubesec.json"
    TRIVY_JSON="$RESULT_DIR/trivy/${STEM}-trivy.json"
    SECRET_JSON="$RESULT_DIR/trivy/${STEM}-trivy-secret.json"

    for JSON_FILE in "$KUBESEC_JSON" "$TRIVY_JSON" "$SECRET_JSON"; do
        if [[ ! -s "$JSON_FILE" ]]; then
            error "JSON output thiếu hoặc rỗng: $JSON_FILE"
            exit 1
        fi
        if ! python3 - "$JSON_FILE" <<'PY'
import json, sys
path = sys.argv[1]
try:
    with open(path, encoding="utf-8") as f:
        json.load(f)
except Exception as exc:
    print(f"[ERROR] JSON không hợp lệ: {path}: {exc}")
    raise SystemExit(1)
PY
        then
            exit 1
        fi
    done

    NORM_FILE="$NORMALIZED_DIR/${STEM}.normalized.json"
else
    KUBESEC_JSON="$RESULT_DIR/kubesec/manifest-kubesec.json"
    TRIVY_JSON="$RESULT_DIR/trivy/manifest-trivy.json"

    for JSON_FILE in "$KUBESEC_JSON" "$TRIVY_JSON"; do
        if [[ ! -s "$JSON_FILE" ]]; then
            error "JSON output thiếu hoặc rỗng: $JSON_FILE"
            exit 1
        fi
        if ! python3 - "$JSON_FILE" <<'PY'
import json, sys
path = sys.argv[1]
try:
    with open(path, encoding="utf-8") as f:
        json.load(f)
except Exception as exc:
    print(f"[ERROR] JSON không hợp lệ: {path}: {exc}")
    raise SystemExit(1)
PY
        then
            exit 1
        fi
    done

    SECRET_JSON="$RESULT_DIR/trivy/manifest-trivy-secret.json"
    NORM_FILE="$NORMALIZED_DIR/manifest.normalized.json"
fi

python3 "$NORMALIZER" --kubesec "$KUBESEC_JSON" --config "$TRIVY_JSON" --secret "$SECRET_JSON" --output "$NORM_FILE"
NORM_EXIT=$?
if [[ $NORM_EXIT -ne 0 ]]; then
    error "normalize_manifest.py thất bại (exit code: $NORM_EXIT)."
    exit "$NORM_EXIT"
fi
python3 "$REPORTER" --normalized "$NORM_FILE" --output-dir "$OUTPUT_DIR"
REPORT_EXIT=$?
if [[ $REPORT_EXIT -ne 0 && $REPORT_EXIT -ne 3 ]]; then
    error "report_manifest.py thất bại (exit code: $REPORT_EXIT)."
    exit "$REPORT_EXIT"
fi

# ------------------------------------------------------------------------------
# 3. Tổng kết
# ------------------------------------------------------------------------------
echo
echo "======================================================================"
echo " MANIFEST PIPELINE HOÀN TẤT"
echo "======================================================================"

if [[ "$MODE" == "SINGLE" ]]; then
    STEM="$(basename "$MANIFEST_ARG")"
    STEM="${STEM%.*}"
    echo "Manifest : $MANIFEST_ARG"
    echo "JSON     : $RESULT_DIR/kubesec/${STEM}-kubesec.json"
    echo "JSON     : $RESULT_DIR/trivy/${STEM}-trivy.json"
    echo "JSON     : $RESULT_DIR/trivy/${STEM}-trivy-secret.json"
    echo "Report   : $OUTPUT_DIR/${STEM}_report.pdf"
else
    echo "Manifest : $MANIFEST_DIR"
    echo "Report   : $OUTPUT_DIR/manifest_report.pdf"
fi

echo "======================================================================"
if [[ $REPORT_EXIT -eq 3 ]]; then
    echo "[WARN] Đã sinh báo cáo cho dữ liệu partial; phiên trả exit 3."
    exit 3
fi
exit "$SCAN_EXIT"

