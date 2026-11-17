"""Searchable session catalogs, derived from immutable saved evidence."""
import csv
from datetime import datetime, timedelta, timezone
import fcntl
import html
import io
import json
import os
from pathlib import Path
import re
from urllib.parse import quote

from report_module.paths import RESULTS_DIR, REPORTS_DIR
from report_module.common import atomic_text, hunter_report_state

FAMILIES = ("image", "manifest", "k8s", "kube-hunter")
COLUMNS = ("family", "session_id", "started_at_utc", "started_at_local", "mode", "target", "scope",
           "status", "scan_status", "coverage", "summary",
           "source_session_id", "html", "pdf", "csv", "raw_dir", "normalized_dir", "metadata")
SESSION_RE = re.compile(r"\d{8}-\d{6}-\d{6}Z-[0-9a-f]{8}\Z")


def load_json(path):
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def source_session(path):
    return next((part for part in Path(path).parts if SESSION_RE.fullmatch(part)), "")


def context_for(family, result_root, meta):
    """Describe the actual target and scope from saved evidence."""
    result_root = Path(result_root)
    inputs = [Path(item["path"]) for stage in meta.get("stages", []) for item in stage.get("inputs", [])
              if item.get("path")]
    paths = [*sorted((result_root / "normalized").glob("*.json")), *inputs,
             *sorted((result_root / "raw").rglob("*.json"))]
    paths.extend(Path(item["path"]) for item in meta.get("artifacts", [])
                 if item.get("path", "").endswith(".json") and not item["path"].endswith(".meta.json"))
    documents, seen = [], set()
    for path in paths:
        if str(path) in seen or path.name.endswith(".meta.json"):
            continue
        seen.add(str(path))
        document = load_json(path)
        if document:
            documents.append(document)
    schema = {"image": "trivy-normalized/1", "manifest": "manifest-normalized/1",
              "k8s": None, "kube-hunter": "kube-hunter-normalized/1"}.get(family)
    data = next((d for d in documents if (d.get("schema") == schema if schema else
                 "cluster" in d and "misconfigs" in d)), {})
    if not data and family == "image":
        data = next((d for d in documents if d.get("ArtifactType") == "container_image"), {})
    if not data and family == "manifest":
        slots = {}
        for d in documents:
            if d.get("source_tool") == "kubesec":
                slots["kubesec"] = d
            elif d.get("source_tool") == "trivy":
                slots["secret" if "secret" in d.get("scan_type", "") else "trivy"] = d
        data = {"report_inputs": slots}
    summary = data.get("summary") or {}
    scan = data.get("scan") or {}
    sidecars = [load_json(p) for p in (result_root / "raw").rglob("*.meta.json")]
    scan = scan or next((d for d in sidecars if "scanner_exit_code" in d), {})
    target, scope, description, coverage = "", "", "", (scan.get("coverage") or {}).get("status", "unknown")
    if family == "image":
        target = str(data.get("artifact") or data.get("ArtifactName") or scan.get("requested_image") or "")
        if not target:
            command = meta.get("command") or []
            target = str(command[1]) if len(command) == 2 else ""
        scope = "single-image"
        runtime = summary.get("runtime_scope") or {}
        if runtime:
            description = "{} advisory; {} Critical/High; {} secret".format(
                runtime.get("findings_or_units", 0), runtime.get("critical_high", 0), len(data.get("secrets") or []))
    elif family == "manifest":
        slots = data.get("report_inputs") or {}
        config = slots.get("trivy") or {}
        kubesec = slots.get("kubesec") or {}
        inventory = config.get("expected_files") or kubesec.get("expected_files") or []
        requested = str(config.get("target_path") or kubesec.get("target_directory") or "")
        single = Path(requested).suffix.lower() in {".yaml", ".yml"}
        scope = "single-manifest" if single else "all-manifests"
        names = [str(item.get("relative_path") or Path(item.get("path", "")).name) for item in inventory]
        target = Path(requested).name if single else (str(len(names)) + " manifest: " + ", ".join(names))
        description = "{} misconfig; {} secret".format(summary.get("misconfig_after_dedupe", ""),
                                                       summary.get("secret_after_dedupe", ""))
        states = [d.get("execution_status") or d.get("status") for d in slots.values() if d]
        scan = {"status": "error" if any(s in {"error", "failed", "timeout"} for s in states)
                else "success" if states and all(s in {"success", "success_with_findings"} for s in states) else "unknown"}
        config_coverage = (data.get("coverage") or {}).get("config") or config.get("coverage") or {}
        coverage = ("missing-target-evidence" if config_coverage.get("expected_without_target_evidence")
                    else "reported" if config_coverage.get("expected_manifest_files") else "unknown")
    elif family == "k8s":
        target = str(data.get("cluster") or scan.get("context") or "")
        scope = "cluster"
        if summary:
            description = "{} misconfig; {} vulnerability; {} secret".format(
                summary.get("misconfig_after_dedupe", 0), summary.get("vulnerability_after_dedupe", 0), summary.get("secrets", 0))
    elif family == "kube-hunter":
        targets = data.get("targets") or []
        target = ", ".join(str(t.get("role", "")) + " " + str(t.get("address", "")) for t in targets)
        scope = "remote-nodes"
        if summary:
            description = "{} target; {} thiếu dữ liệu; {} vulnerability".format(
                summary.get("targets", 0), summary.get("missing_targets", 0), summary.get("vulnerabilities", 0))
        aggregate = hunter_report_state(targets)
        coverage = aggregate['coverage']
        scan = {'status': aggregate['status']}
    source_ids = sorted({source_session(path) for path in inputs
                         if source_session(path) and source_session(path) != meta.get("session_id")})
    return {"target": target, "scope": scope, "summary": description, "coverage": coverage,
            "scan_status": scan.get("status", "unknown"), "source_session_id": ", ".join(source_ids)}


from report_module.privacy import csv_safe

def local_time(value):
    try:
        when = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        return when.astimezone(timezone(timedelta(hours=7))).strftime("%Y-%m-%d %H:%M:%S +07:00")
    except (ValueError, AttributeError):
        return ""


def collect_rows():
    rows = []
    for sidecar in sorted(RESULTS_DIR.glob("*/*/session.meta.json")):
        if sidecar.is_symlink():
            continue
        family, sid = sidecar.parent.parent.name, sidecar.parent.name
        if not SESSION_RE.fullmatch(sid):
            continue
        meta = load_json(sidecar)
        context = context_for(family, sidecar.parent, meta)
        report_root = Path((meta.get("reports_dirs") or {}).get(family) or REPORTS_DIR / family / sid)
        files = sorted(p for p in report_root.iterdir() if p.is_file()) if report_root.is_dir() else []
        def matches(extension):
            return [str(path) for path in files if path.suffix.lower() == extension]
        kind = meta.get("kind") or ""
        mode = "report" if kind.startswith("report-") else "normalize" if kind.startswith("normalize-") else "scan"
        data_dirs = {"raw_dir": sidecar.parent / "raw", "normalized_dir": sidecar.parent / "normalized"}
        if mode in ("report", "normalize"):
            for source_id in context["source_session_id"].split(", "):
                if not SESSION_RE.fullmatch(source_id):
                    continue
                for key, directory in data_dirs.items():
                    source_dir = RESULTS_DIR / family / source_id / directory.name
                    if (not any(p.is_file() for p in directory.rglob("*")) and source_dir.is_dir()
                            and any(p.is_file() for p in source_dir.rglob("*"))):
                        data_dirs[key] = source_dir
        row = {**context, "family": family, "session_id": sid,
               "started_at_utc": meta.get("started_at", ""), "started_at_local": local_time(meta.get("started_at", "")),
               "mode": mode,
               "status": meta.get("status", "invalid"), "html": matches(".html"), "pdf": matches(".pdf"),
               "csv": matches(".csv"), "raw_dir": str(data_dirs["raw_dir"]),
               "normalized_dir": str(data_dirs["normalized_dir"]), "metadata": str(sidecar)}
        rows.append(row)
    return sorted(rows, key=lambda row: (row["started_at_utc"], row["family"]), reverse=True)


def relative_url(path, base):
    return quote(os.path.relpath(str(path), str(base)), safe="/")


def render_index(rows, base, title):
    esc = lambda value: html.escape(str(value), quote=True)
    body = []
    for row in rows:
        links = []
        for key, label in (("html", "HTML"), ("pdf", "PDF"), ("csv", "CSV"),
                           ("raw_dir", "Raw"), ("normalized_dir", "Normalized"), ("metadata", "Metadata")):
            values = row[key] if isinstance(row[key], list) else [row[key]]
            for i, value in enumerate(values):
                suffix = " " + str(i + 1) if len(values) > 1 else ""
                links.append('<a href="' + esc(relative_url(value, base)) + '">' + label + suffix + "</a>")
        cells = [row["family"], row["session_id"] + "\n" + row["started_at_local"],
                 row["target"] + "\n" + row["scope"],
                 row["mode"] + " · " + row["status"] + "\nCoverage: " + row["coverage"],
                 row["summary"] + ("\nNguồn: " + row["source_session_id"] if row["source_session_id"] else "")]
        body.append("<tr>" + "".join("<td>" + esc(value).replace("\n", "<br>") + "</td>" for value in cells)
                    + "<td>" + " · ".join(links) + "</td></tr>")
    return """<!doctype html><html lang="vi"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>""" + esc(title) + """</title>
<style>body{font:15px system-ui,sans-serif;margin:24px;color:#172033}h1{font-size:24px}
input{padding:10px;width:min(650px,90%);margin:10px 0}table{border-collapse:collapse;width:100%;font-size:13px}
td,th{border:1px solid #d8dee9;padding:9px;text-align:left;vertical-align:top;overflow-wrap:anywhere}
th{background:#edf2f8}a{color:#1652a0}tr[hidden]{display:none}.hint{color:#526075}.table{overflow:auto}</style></head><body>
<h1>""" + esc(title) + """</h1><p class="hint">Giờ Việt Nam (UTC+7). mode=report là tạo lại báo cáo từ bằng chứng cũ.
Trạng thái success phản ánh thực thi; xem coverage và phạm vi trước khi đối chiếu.</p>
<label for="search">Tìm theo phiên, mục tiêu, phạm vi, trạng thái hoặc nguồn</label><br>
<input id="search" type="search" placeholder="Ví dụ: baseline, all-manifests, partial" autocomplete="off">
<p><a href="index.csv">Tải chỉ mục CSV</a></p><div class="table"><table><thead><tr>
<th>Loại</th><th>Phiên / thời gian VN</th><th>Mục tiêu / phạm vi</th>
<th>Thực thi / coverage</th><th>Kết quả</th><th>Tệp</th></tr></thead><tbody>""" + "".join(body) + """</tbody></table></div>
<script>document.getElementById('search').addEventListener('input',function(){
var q=this.value.toLocaleLowerCase();document.querySelectorAll('tbody tr').forEach(function(row){
row.hidden=row.textContent.toLocaleLowerCase().indexOf(q)<0;});});</script></body></html>"""


def write_indexes(rows, base, title):
    base.mkdir(parents=True, exist_ok=True)
    out = io.StringIO(newline="")
    writer = csv.DictWriter(out, fieldnames=COLUMNS)
    writer.writeheader()
    for row in rows:
        values = {}
        for key in COLUMNS:
            value = row.get(key, "")
            if key in {"html", "pdf", "csv"}:
                value = " | ".join(os.path.relpath(path, base) for path in value)
            elif key in {"raw_dir", "normalized_dir", "metadata"}:
                value = os.path.relpath(value, base)
            values[key] = csv_safe(value)
        writer.writerow(values)
    atomic_text(base / "index.csv", "\ufeff" + out.getvalue())
    atomic_text(base / "index.html", render_index(rows, base, title))


def refresh_catalogs():
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    with (RESULTS_DIR / ".catalog.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        rows = collect_rows()
        families = sorted(set(FAMILIES) | {row["family"] for row in rows})
        for area in (RESULTS_DIR, REPORTS_DIR):
            write_indexes(rows, area, "Chỉ mục các phiên kiểm thử bảo mật")
            for family in families:
                write_indexes([row for row in rows if row["family"] == family], area / family,
                              "Các phiên " + family)
        return rows


def main():
    rows = refresh_catalogs()
    print("Indexed", len(rows), "sessions:", REPORTS_DIR / "index.html")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
