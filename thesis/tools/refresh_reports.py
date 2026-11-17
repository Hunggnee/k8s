#!/usr/bin/env python3
"""Rebuild reports into new sessions from saved evidence; never invokes scanners."""
import argparse
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from report_module.catalog import collect_rows, refresh_catalogs
from report_module.paths import PROJECT_ROOT, RESULTS_DIR


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--family", choices=("image", "manifest", "k8s", "kube-hunter"))
    parser.add_argument("--source-session", help="Chỉ xử lý session nguồn này")
    parser.add_argument("--no-pdf", action="store_true", help="Tạo HTML/CSV, bỏ bước xuất PDF")
    args = parser.parse_args()
    # Snapshot sources before generating anything, so derived reports never loop.
    sources = [row for row in collect_rows() if row["family"] in ("image", "manifest", "k8s", "kube-hunter")
               and row["mode"] == "scan"
               and row["status"] in ("success", "partial")
               and (not args.family or row["family"] == args.family)
               and (not args.source_session or row["session_id"] == args.source_session)]
    failures = 0
    for row in sources:
        family = row["family"]
        result_root = RESULTS_DIR / family / row["session_id"]
        normalized = sorted((result_root / "normalized").glob("*.json"))
        if family in ("image", "manifest", "k8s") and not normalized:
            print("SKIP missing normalized evidence:", result_root, file=sys.stderr)
            failures += 1
            continue
        script = {"image": "report_image.py", "manifest": "report_manifest.py",
                  "k8s": "report_k8s.py", "kube-hunter": "report_kube_hunter.py"}[family]
        command = [sys.executable, "-B", str(PROJECT_ROOT / "report_module/generators" / script)]
        if family == "manifest":
            command += ["--normalized", str(normalized[0])]
        elif family == "kube-hunter":
            raw = result_root / "raw"
            if (raw / "kube-hunter-master.json").is_file() or (raw / "kube-hunter-worker.json").is_file():
                command += ["--input-dir", str(raw)]
            else:
                from report_module.catalog import load_json
                evidence = load_json(normalized[0]) if normalized else {}
                paths = [item["path"] for item in evidence.get("source_files", [])
                         if item.get("path") and Path(item["path"]).is_file()]
                if not paths:
                    print("SKIP missing raw evidence:", raw, file=sys.stderr)
                    failures += 1
                    continue
                command += ["--json", *paths]
        else:
            command += ["--json", str(normalized[0])]
        if args.no_pdf:
            command.append("--no-pdf")
        env = {key: value for key, value in os.environ.items() if not key.startswith("THESIS_")}
        print("Rebuild:", family, row["session_id"], flush=True)
        proc = subprocess.run(command, cwd=PROJECT_ROOT, env=env, check=False)
        failures += proc.returncode != 0
    refresh_catalogs()
    print("Source sessions:", len(sources), "failed/skipped:", failures)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
