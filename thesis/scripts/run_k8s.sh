#!/usr/bin/env bash
set -u
SESSION_COMMAND=("$0" "$@")

# ================================================================
# Kubernetes Cluster Security Pipeline (Trivy k8s)
#   1. Quét cluster (context kubectl hiện tại) -> results/k8s/<session>/raw/trivy-k8s.json
#   2. Chuẩn hóa JSON (gộp trùng, gắn nhãn)    -> results/k8s/<session>/normalized/trivy-k8s.normalized.json
#   3. Tạo báo cáo PDF từ JSON đã chuẩn hóa    -> reports/k8s/<session>/
# Pipeline này độc lập với run_kube_hunter.sh.
# ================================================================

set -o pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

SCANNER="$PROJECT_ROOT/scanners/cluster/scan_trivy_k8s.py"
NORMALIZER="$PROJECT_ROOT/report_module/normalize/normalize_k8s.py"
RULES_FILE="$PROJECT_ROOT/report_module/config/triage_rules.yaml"
REPORTER="$PROJECT_ROOT/report_module/generators/report_k8s.py"

usage() {
    echo "Usage: $0"
    echo
    echo "Quét cluster của kubectl context hiện tại bằng Trivy, chuẩn hóa kết quả rồi tạo báo cáo PDF."
    echo "Không cần tham số."
}

if [[ $# -ne 0 ]]; then
    case "$1" in
        -h|--help) usage; exit 0 ;;
        *) echo "[ERROR] Script này không nhận tham số."; usage; exit 1 ;;
    esac
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "[ERROR] Không tìm thấy python3."
    exit 1
fi

source "$PROJECT_ROOT/scripts/session.sh"
session_start "$PROJECT_ROOT" "trivy-k8s" || exit 1
RESULT_DIR="$THESIS_RESULTS_DIR/raw"
NORMALIZED_DIR="$THESIS_RESULTS_DIR/normalized"
OUTPUT_DIR="$THESIS_REPORTS_DIR"
JSON_FILE="$RESULT_DIR/trivy-k8s.json"
NORM_FILE="$NORMALIZED_DIR/trivy-k8s.normalized.json"

if [[ ! -f "$SCANNER" ]]; then
    echo "[ERROR] Không tìm thấy scanner: $SCANNER"
    exit 1
fi

if [[ ! -f "$NORMALIZER" ]]; then
    echo "[ERROR] Không tìm thấy normalizer: $NORMALIZER"
    exit 1
fi

if [[ ! -f "$RULES_FILE" ]]; then
    echo "[ERROR] Không tìm thấy file luật: $RULES_FILE"
    exit 1
fi

if ! python3 -c 'import yaml' >/dev/null 2>&1; then
    echo "[ERROR] normalize_k8s.py cần PyYAML. Cài bằng: pip install pyyaml"
    exit 1
fi

if [[ ! -f "$REPORTER" ]]; then
    echo "[ERROR] Không tìm thấy report module: $REPORTER"
    exit 1
fi

# Kiểm tra những thứ bước 2 và 3 cần TRƯỚC khi quét: một lần quét kéo dài tới 10 phút.
if ! command -v weasyprint >/dev/null 2>&1; then
    echo "[ERROR] Không tìm thấy weasyprint trong PATH (cần cho bước tạo PDF). Cài bằng: pip install weasyprint"
    exit 1
fi

if ! python3 "$NORMALIZER" --rules "$RULES_FILE" --validate; then
    echo "[ERROR] File luật không hợp lệ: $RULES_FILE (dừng trước khi quét để khỏi mất thời gian)."
    exit 1
fi

mkdir -p "$RESULT_DIR" "$NORMALIZED_DIR" "$OUTPUT_DIR"

printf '%s\n' '======================================================================'
printf '%s\n' ' Kubernetes Cluster Security Pipeline (Trivy)'
printf '%s\n' '======================================================================'
printf 'JSON         : %s\n' "$JSON_FILE"
printf 'Normalized   : %s\n' "$NORM_FILE"
printf '%s\n' '======================================================================'

# ----------------------------------------------------------------
# 1. Scan cluster bằng Trivy
# ----------------------------------------------------------------
echo
printf '%s\n' '>>> [1/3] SCAN CLUSTER (trivy k8s)'
python3 "$SCANNER" --result-dir "$RESULT_DIR"
SCAN_EXIT=$?

if [[ $SCAN_EXIT -ne 0 && $SCAN_EXIT -ne 3 ]]; then
    echo "[ERROR] scan_trivy_k8s.py thất bại, exit code: $SCAN_EXIT"
    exit "$SCAN_EXIT"
fi

if [[ ! -s "$JSON_FILE" ]]; then
    echo "[ERROR] Không tìm thấy JSON hoặc JSON rỗng: $JSON_FILE"
    exit 1
fi

# scan_trivy_k8s.py đã kiểm tra JSON hợp lệ và có khóa 'Resources' trước khi ghi file, normalize_k8s.py kiểm tra lại khi đọc.

# ----------------------------------------------------------------
# 2. Chuẩn hóa JSON (input của báo cáo)
# ----------------------------------------------------------------
echo
printf '%s\n' '>>> [2/3] NORMALIZE'
python3 "$NORMALIZER" --json "$JSON_FILE" --rules "$RULES_FILE" --output "$NORM_FILE"
NORM_EXIT=$?

if [[ $NORM_EXIT -ne 0 ]]; then
    echo "[ERROR] normalize_k8s.py thất bại, exit code: $NORM_EXIT"
    exit "$NORM_EXIT"
fi

if [[ ! -s "$NORM_FILE" ]]; then
    echo "[ERROR] Không tìm thấy JSON chuẩn hóa hoặc file rỗng: $NORM_FILE"
    exit 1
fi


# ----------------------------------------------------------------
# 3. Tạo PDF từ JSON đã chuẩn hóa
# ----------------------------------------------------------------
echo
printf '%s\n' '>>> [3/3] GENERATE K8S REPORT'
python3 "$REPORTER" --json "$NORM_FILE" --output-dir "$OUTPUT_DIR"
REPORT_EXIT=$?

if [[ $REPORT_EXIT -ne 0 && $REPORT_EXIT -ne 3 ]]; then
    echo "[ERROR] report_k8s.py thất bại, exit code: $REPORT_EXIT"
    exit "$REPORT_EXIT"
fi

printf '%s\n' '======================================================================'
printf '%s\n' ' K8S PIPELINE HOÀN TẤT'
printf '%s\n' '======================================================================'
printf 'JSON       : %s\n' "$JSON_FILE"
printf 'Normalized : %s\n' "$NORM_FILE"
printf 'Output     : %s\n' "$OUTPUT_DIR"
printf '%s\n' '======================================================================'

if [[ $REPORT_EXIT -eq 3 ]]; then
    echo "[WARN] Đã sinh báo cáo cho dữ liệu partial; phiên trả exit 3."
    exit 3
fi
exit "$SCAN_EXIT"
