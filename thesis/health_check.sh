#!/usr/bin/env bash
# health_check.sh
# Quét cụm đang chạy bằng Trivy Kubernetes (cluster + Node Collector) và kube-hunter,
# chuẩn hóa, sinh report và lưu lịch sử từng lần chạy. Không tự cài lịch cron.
#
# Luồng:
#   1. Khóa chống chạy chồng và kiểm tra dependency trước khi quét.
#   2. Trivy K8s -> history/<timestamp>/trivy-k8s.json -> trivy-k8s.normalized.json.
#   3. report_module/generators/report_k8s.py -> HTML/PDF/CSV cùng thư mục.
#   4. kube-hunter -> history/<timestamp>/kube-hunter/ -> HTML/PDF/CSV cùng thư mục đó.
#   5. Lưu snapshot cluster, log và metadata trong đúng thư mục lần chạy.
#   6. Giữ lại KEEP_RUNS lần chạy gần nhất
#
# LƯU Ý:
# - Chỉ quét cluster: không gọi pipeline image/manifest độc lập hoặc Kubesec.
# - Kích hoạt $HOME/thesis-env để dùng đúng Python và công cụ khi chạy cron.
# - kube-hunter dùng KH_MASTER_IP/KH_WORKER_IP hoặc IP mặc định của scanner.
# - Node Collector phải được cấu hình trong scanners/cluster/scan_trivy_k8s.py.
#   Với cluster có control-plane taint, scan_trivy_k8s.py cần dùng:
#     --tolerations node-role.kubernetes.io/control-plane=:NoSchedule
#
# Exit code:
#   0 = thành công
#   1 = lỗi prerequisite/scan/normalize/report
#   3 = kube-hunter chỉ quét được một phần, báo cáo vẫn được lưu
#   0 = bỏ qua nếu lần chạy trước vẫn đang chạy

set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KEEP_RUNS="${KEEP_RUNS:-96}"

if [[ ! "$KEEP_RUNS" =~ ^(0|[1-9][0-9]*)$ ]]; then
    echo "[ERROR] KEEP_RUNS phải là số nguyên không âm (0 = giữ toàn bộ lịch sử)." >&2
    exit 1
fi

# Bổ sung PATH cho môi trường chạy định kỳ, giữ ưu tiên của shell hiện tại.
export PATH="$PATH:$HOME/.local/bin:/usr/local/bin:/usr/local/sbin:/usr/bin:/bin"

# Kích hoạt venv của dự án trước khi kiểm tra và gọi công cụ.
source "$HOME/thesis-env/bin/activate"
export KUBECONFIG="${KUBECONFIG:-$HOME/.kube/config}"

SCANNER="$ROOT/scanners/cluster/scan_trivy_k8s.py"
NORMALIZER="$ROOT/report_module/normalize/normalize_k8s.py"
RULES_FILE="$ROOT/report_module/config/triage_rules.yaml"
REPORT_SCRIPT="$ROOT/report_module/generators/report_k8s.py"
HUNTER_SCANNER="$ROOT/scanners/cluster/scan_kube_hunter.py"
HUNTER_REPORT_SCRIPT="$ROOT/report_module/generators/report_kube_hunter.py"

HISTORY="$ROOT/history"
LOG_DIR="$ROOT/logs"
LOG_FILE="$LOG_DIR/run_all.log"
LOCK_FILE="/tmp/thesis_run_all.lock"

mkdir -p "$HISTORY" "$LOG_DIR"
cd "$ROOT"

log() {
    printf '%s [%s] %s\n' "$(date '+%F %T')" "$1" "${*:2}" | tee -a "$LOG_FILE"
}

# ---------------------------------------------------------------------------
# Chặn chạy chồng: cron 30 phút nhưng lần trước có thể chưa kết thúc.
# ---------------------------------------------------------------------------
exec 9>"$LOCK_FILE"
if ! flock -n 9; then
    log SKIP "Lần quét trước vẫn đang chạy, bỏ qua lượt này."
    exit 0
fi

TS="$(date '+%Y%m%d-%H%M%S')"
START_ISO="$(date --iso-8601=seconds)"
RUN_DIR="$HISTORY/$TS"
LATEST_JSON="$RUN_DIR/trivy-k8s.json"
NORM_FILE="$RUN_DIR/trivy-k8s.normalized.json"
HUNTER_DIR="$RUN_DIR/kube-hunter"

on_error() {
    log ERROR "Dừng ở dòng $LINENO (lệnh: $BASH_COMMAND)"
}
trap on_error ERR

START_EPOCH="$(date +%s)"
REPORT_OK=0
HUNTER_SCAN_EXIT=1
HUNTER_REPORT_OK=0

# Không dùng lại thư mục của một phiên khác nếu trùng timestamp.
mkdir "$RUN_DIR"
mkdir "$HUNTER_DIR"

log INFO "===== Bắt đầu Trivy K8s + kube-hunter: $TS ====="

# ---------------------------------------------------------------------------
# 1. Kiểm tra prerequisite (làm TRƯỚC khi quét vì một lần quét kéo dài tới 10 phút)
# ---------------------------------------------------------------------------
for cmd in kubectl python3 trivy kube-hunter weasyprint; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        log ERROR "Thiếu lệnh: $cmd (PATH=$PATH)"
        exit 1
    fi
done

[[ -f "$SCANNER" ]] || {
    log ERROR "Không thấy scanner: $SCANNER"
    exit 1
}

[[ -f "$NORMALIZER" ]] || {
    log ERROR "Không thấy normalizer: $NORMALIZER"
    exit 1
}

[[ -f "$RULES_FILE" ]] || {
    log ERROR "Không thấy file luật: $RULES_FILE"
    exit 1
}

[[ -f "$REPORT_SCRIPT" ]] || {
    log ERROR "Không thấy report script: $REPORT_SCRIPT"
    exit 1
}

for file in "$HUNTER_SCANNER" "$HUNTER_REPORT_SCRIPT"; do
    [[ -f "$file" ]] || {
        log ERROR "Không thấy module kube-hunter: $file"
        exit 1
    }
done

export THESIS_RUN_ID="${THESIS_RUN_ID:-$(python3 -c 'import uuid; print(uuid.uuid4().hex)')}"

if ! python3 -c 'import yaml, packaging' >/dev/null 2>&1; then
    log ERROR "normalize_k8s.py cần PyYAML và packaging trong Python hiện tại."
    exit 1
fi

if ! python3 "$NORMALIZER" --rules "$RULES_FILE" --validate >>"$LOG_FILE" 2>&1; then
    log ERROR "File luật không hợp lệ: $RULES_FILE (dừng trước khi quét để khỏi mất thời gian)."
    exit 1
fi

CONTEXT="$(kubectl config current-context)"
log INFO "Cluster context: $CONTEXT"

if ! kubectl --request-timeout=15s get nodes >/dev/null 2>&1; then
    log ERROR "Không kết nối được Kubernetes API server."
    exit 1
fi

log INFO "Node status:"
kubectl get nodes -o wide | tee -a "$LOG_FILE"

# ---------------------------------------------------------------------------
# Dọn namespace tạm của Trivy nếu còn sót từ lần chạy trước.
# ---------------------------------------------------------------------------
if kubectl get namespace trivy-temp >/dev/null 2>&1; then
    log WARN "Còn namespace trivy-temp của lần trước, đang xóa..."
    kubectl delete namespace trivy-temp \
        --ignore-not-found \
        --wait=true \
        --timeout=120s >>"$LOG_FILE" 2>&1 \
        || log WARN "Chưa xóa hết trivy-temp; kiểm tra kubectl get ns trivy-temp."
fi

# ---------------------------------------------------------------------------
# 2. Scan cluster bằng scanner có sẵn.
#
# scan_trivy_k8s.py chịu trách nhiệm thực hiện Trivy K8s + Node Collector.
# Không gọi trực tiếp `trivy` ở đây để tránh nhân đôi logic với scanner.
# ---------------------------------------------------------------------------
SCANNER_LOG="$RUN_DIR/trivy-pipeline.log"

log INFO "[1/5] Gọi scanner: $SCANNER"

if ! python3 "$SCANNER" --result-dir "$RUN_DIR" >"$SCANNER_LOG" 2>&1; then
    cat "$SCANNER_LOG" >>"$LOG_FILE"
    log ERROR "Scanner Trivy K8s thất bại."
    tail -n 30 "$SCANNER_LOG" | sed 's/^/    | /' | tee -a "$LOG_FILE"
    log ERROR "Debug: kubectl get jobs -A"
    log ERROR "Debug: kubectl get pods -A -o wide"
    log ERROR "Debug: kubectl get events -A --sort-by='.lastTimestamp'"
    exit 1
fi

cat "$SCANNER_LOG" >>"$LOG_FILE"

# Scanner phải tạo JSON latest.
if [[ ! -s "$LATEST_JSON" ]]; then
    log ERROR "Scanner chạy xong nhưng không có JSON: $LATEST_JSON"
    log ERROR "Debug: kubectl get jobs -A"
    log ERROR "Debug: kubectl get pods -A -o wide"
    log ERROR "Debug: kubectl get events -A --sort-by='.lastTimestamp'"
    exit 1
fi

# Kiểm tra JSON cơ bản nếu jq có sẵn.
if command -v jq >/dev/null 2>&1; then
    if ! jq empty "$LATEST_JSON" >/dev/null 2>&1; then
        log ERROR "JSON Trivy không hợp lệ: $LATEST_JSON"
        exit 1
    fi
fi

log INFO "Trivy K8s scan thành công: $LATEST_JSON"

# ---------------------------------------------------------------------------
# 3. Chuẩn hóa JSON (input của báo cáo)
# ---------------------------------------------------------------------------
log INFO "[2/5] Chuẩn hóa JSON: $NORMALIZER"

if ! python3 "$NORMALIZER" \
        --json "$LATEST_JSON" \
        --rules "$RULES_FILE" \
        --output "$NORM_FILE" >>"$LOG_FILE" 2>&1; then
    log ERROR "normalize_k8s.py thất bại."
    exit 1
fi

if [[ ! -s "$NORM_FILE" ]]; then
    log ERROR "Không thấy JSON chuẩn hóa hoặc file rỗng: $NORM_FILE"
    exit 1
fi

log INFO "Chuẩn hóa thành công: $NORM_FILE"

# ---------------------------------------------------------------------------
# 4. Tạo history theo timestamp (JSON gốc + JSON chuẩn hóa + snapshot cluster).
#    Làm trước bước report để report lỗi vẫn còn dữ liệu của lần quét.
# ---------------------------------------------------------------------------
# Snapshot cluster tại thời điểm scan, phục vụ debug/audit.
kubectl get nodes -o wide >"$RUN_DIR/nodes.txt" 2>&1 || true
kubectl get pods -A -o wide >"$RUN_DIR/pods.txt" 2>&1 || true
kubectl get jobs -A >"$RUN_DIR/jobs.txt" 2>&1 || true
kubectl get events -A --sort-by='.lastTimestamp' >"$RUN_DIR/events.txt" 2>&1 || true

cat >"$RUN_DIR/metadata.txt" <<EOF
timestamp=$TS
run_id=$THESIS_RUN_ID
started_at=$START_ISO
context=$CONTEXT
scanner=$SCANNER
normalizer=$NORMALIZER
rules=$RULES_FILE
hunter_scanner=$HUNTER_SCANNER
hunter_reporter=$HUNTER_REPORT_SCRIPT
hunter_result_dir=$HUNTER_DIR
EOF

# ---------------------------------------------------------------------------
# 5. Sinh report từ JSON đã chuẩn hóa (ghi vào history của lần chạy này).
# ---------------------------------------------------------------------------
log INFO "[3/5] Gọi report script: $REPORT_SCRIPT"

if python3 "$REPORT_SCRIPT" \
        --json "$NORM_FILE" \
        --output-dir "$RUN_DIR" \
        >>"$LOG_FILE" 2>&1; then

    REPORT_OK=1

    log INFO "Sinh report thành công."
else
    log ERROR "Report script thất bại."
fi

echo "report_ok=$REPORT_OK" >>"$RUN_DIR/metadata.txt"

# ---------------------------------------------------------------------------
# 6. Quét kube-hunter và chỉ đọc kết quả trong đúng phiên hiện tại khi báo cáo.
# ---------------------------------------------------------------------------
HUNTER_LOG="$HUNTER_DIR/hunter-pipeline.log"
log INFO "[4/5] Gọi kube-hunter: $HUNTER_SCANNER"
if python3 "$HUNTER_SCANNER" --result-dir "$HUNTER_DIR" >"$HUNTER_LOG" 2>&1; then
    HUNTER_SCAN_EXIT=0
else
    HUNTER_SCAN_EXIT=$?
fi
case "$HUNTER_SCAN_EXIT" in
    0) log INFO "kube-hunter quét thành công mọi mục tiêu." ;;
    3) log WARN "kube-hunter chỉ quét được một phần; vẫn sinh báo cáo, phiên trả mã 3." ;;
    *) log ERROR "kube-hunter thất bại (exit $HUNTER_SCAN_EXIT); xem $HUNTER_LOG." ;;
esac

if [[ "$HUNTER_SCAN_EXIT" == 0 || "$HUNTER_SCAN_EXIT" == 3 ]]; then
    log INFO "[5/5] Gọi report kube-hunter: $HUNTER_REPORT_SCRIPT"
    if python3 "$HUNTER_REPORT_SCRIPT" \
            --input-dir "$HUNTER_DIR" \
            --output-dir "$HUNTER_DIR" >>"$HUNTER_LOG" 2>&1; then
        HUNTER_REPORT_OK=1
        log INFO "Sinh report kube-hunter thành công: $HUNTER_DIR"
    else
        log ERROR "Report kube-hunter thất bại; xem $HUNTER_LOG."
    fi
fi
cat "$HUNTER_LOG" >>"$LOG_FILE"

{
    echo "hunter_scan_exit=$HUNTER_SCAN_EXIT"
    echo "hunter_report_ok=$HUNTER_REPORT_OK"
    echo "finished_at=$(date --iso-8601=seconds)"
} >>"$RUN_DIR/metadata.txt"

# ---------------------------------------------------------------------------
# 7. Giữ lại KEEP_RUNS thư mục timestamp gần nhất.
# ---------------------------------------------------------------------------
if (( KEEP_RUNS > 0 )); then
    mapfile -t OLD_RUNS < <(
        find "$HISTORY" \
            -regextype posix-extended \
            -mindepth 1 \
            -maxdepth 1 \
            -type d \
            -regex '.*/[0-9]{8}-[0-9]{6}' \
            -printf '%f\n' |
        sort |
        head -n "-$KEEP_RUNS"
    )

    for old in "${OLD_RUNS[@]:-}"; do
        [[ -n "$old" ]] && rm -rf "$HISTORY/$old"
    done
fi

ELAPSED=$(( $(date +%s) - START_EPOCH ))

if [[ "$REPORT_OK" == "1" && "$HUNTER_REPORT_OK" == "1" ]]; then
    if [[ "$HUNTER_SCAN_EXIT" == "3" ]]; then
        log WARN "===== Hoàn tất một phần sau ${ELAPSED}s ====="
        log INFO "History: $RUN_DIR"
        exit 3
    fi
    log INFO "===== Hoàn tất sau ${ELAPSED}s ====="
    log INFO "History: $RUN_DIR"
    exit 0
else
    log ERROR "===== Có bước scan/report thất bại sau ${ELAPSED}s ====="
    log ERROR "History: $RUN_DIR"
    exit 1
fi
