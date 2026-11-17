"""Timestamped output sessions. Importing this module creates no files."""
from datetime import datetime, timezone
from functools import wraps
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import sys
import uuid
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from report_module.paths import RESULTS_DIR, REPORTS_DIR, HISTORY_DIR
from report_module.common import atomic_json, atomic_text, now_iso, new_run_id

SESSION_PATTERN = re.compile(r"\d{8}-\d{6}-\d{6}Z-[0-9a-f]{8}\Z")
MANIFEST = "session.meta.json"
CHECKSUMS = "SHA256SUMS"
FAMILY_KINDS = {
    "image": ("image", "scan-image", "normalize-image", "report-image"),
    "manifest": ("manifest", "scan-manifest", "normalize-manifest", "report-manifest"),
    "k8s": ("trivy-k8s", "scan-trivy-k8s", "normalize-trivy-k8s", "report-trivy-k8s"),
    "kube-hunter": ("kube-hunter", "scan-kube-hunter", "report-kube-hunter"),
    "comparison": ("compare-image-cluster",),
    "verification": ("verify-data-contract",),
    "misc": ("manual",),
}
SCAN_KINDS = {kind for kinds in FAMILY_KINDS.values() for kind in kinds
              if kind.startswith("scan-") or kind in {"image", "manifest", "trivy-k8s", "kube-hunter"}}
SCAN_KINDS.add("health-check")

def families_for_kind(kind):
    if kind == "health-check":
        return ("k8s", "kube-hunter")
    for family, kinds in FAMILY_KINDS.items():
        if kind in kinds:
            return (family,)
    raise ValueError("Không nhận diện loại phiên: " + str(kind))

def family_env_key(family, area):
    return "THESIS_" + family.upper().replace("-", "_") + "_" + area.upper() + "_DIR"

ENV_KEYS = ("THESIS_SESSION_ID", "THESIS_RUN_ID", "THESIS_SESSION_STARTED_AT",
            "THESIS_SESSION_KIND", "THESIS_RESULTS_DIR", "THESIS_REPORTS_DIR",
            "THESIS_SESSION_MANAGED", "THESIS_SESSION_HISTORY_DIR") + tuple(
                family_env_key(family, area) for family in FAMILY_KINDS for area in ("results", "reports"))
_current = None
_stage = None


def digest(path):
    hasher = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            hasher.update(block)
    return hasher.hexdigest()


class Session:
    def __init__(self, kind, *, join=False, command=None):
        self.owns = not join
        self.extra_dirs = set()
        if join:
            self.session_id = os.environ["THESIS_SESSION_ID"]
            if not SESSION_PATTERN.fullmatch(self.session_id):
                raise ValueError("THESIS_SESSION_ID không phải timestamp phiên hợp lệ")
            self.run_id = os.environ["THESIS_RUN_ID"]
            self.started_at = os.environ["THESIS_SESSION_STARTED_AT"]
            self.kind = os.environ["THESIS_SESSION_KIND"]
        else:
            self.session_id = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%fZ-") + uuid.uuid4().hex[:8]
            self.run_id = uuid.uuid4().hex
            self.started_at = now_iso()
            self.kind = kind
        self.families = families_for_kind(self.kind)
        self.result_roots = {family: RESULTS_DIR / family / self.session_id for family in self.families}
        self.report_roots = {family: REPORTS_DIR / family / self.session_id for family in self.families}
        self.results = self.result_roots[self.families[0]]
        self.reports = self.report_roots[self.families[0]]
        if join:
            meta = json.loads((self.results / MANIFEST).read_text(encoding="utf-8"))
            if meta.get("run_id") != self.run_id or meta.get("status") != "running":
                raise ValueError("Phiên đã kết thúc hoặc run ID không khớp; hãy tạo phiên mới")
            self.command = meta.get("command", [])
        else:
            # New evidence may contain credentials in raw JSON/diagnostics.
            os.umask(0o077)
            self.command = command or list(sys.argv)
            for root in self.result_roots.values():
                root.mkdir(parents=True, exist_ok=False)
                (root / "raw").mkdir()
                (root / "normalized").mkdir()
            for root in self.report_roots.values():
                root.mkdir(parents=True, exist_ok=False)
            self.write_manifests("running", None, [], [])
        self.export()

    def export(self):
        values = {
            "THESIS_SESSION_ID": self.session_id, "THESIS_RUN_ID": self.run_id,
            "THESIS_SESSION_STARTED_AT": self.started_at, "THESIS_SESSION_KIND": self.kind,
            "THESIS_RESULTS_DIR": str(self.results), "THESIS_REPORTS_DIR": str(self.reports),
            "THESIS_SESSION_MANAGED": "1",
        }
        for family in self.families:
            values[family_env_key(family, "results")] = str(self.result_roots[family])
            values[family_env_key(family, "reports")] = str(self.report_roots[family])
        os.environ.update(values)
        return values

    def roots(self, extra=()):
        roots = [(area, root) for mapping, area in ((self.result_roots, "results"), (self.report_roots, "reports"))
                 for root in mapping.values()]
        history = os.environ.get("THESIS_SESSION_HISTORY_DIR")
        if history:
            path = Path(history).resolve()
            if path.parent != HISTORY_DIR.resolve() or path.name != self.session_id:
                raise ValueError("Thư mục history không thuộc phiên hiện tại")
            roots.append(("history", path))
        roots.extend(("custom", Path(path)) for path in sorted(set(extra)))
        return roots

    def artifacts(self, roots):
        records, seen = [], set()
        for area, root in roots:
            if not root.is_dir():
                continue
            for path in sorted(root.rglob("*")):
                if (not path.is_file() or path.is_symlink()
                        or any(parent.is_symlink() for parent in path.parents)
                        or path.name in {MANIFEST, CHECKSUMS} or path.name.endswith(".tmp")):
                    continue
                absolute = str(path.resolve())
                if absolute in seen:
                    continue
                seen.add(absolute)
                records.append({"area": area, "path": absolute, "relative_path": path.relative_to(root).as_posix(),
                                "sha256": digest(path), "bytes": path.stat().st_size})
        return records

    def write_manifests(self, status, exit_code, stages, artifacts, *, error=None, extra=()):
        roots = self.roots(extra)
        meta = {"schema": "output-session/2", "session_id": self.session_id, "run_id": self.run_id,
                "kind": self.kind, "timezone": "UTC", "started_at": self.started_at,
                "finished_at": None if status == "running" else now_iso(), "status": status,
                "exit_code": exit_code, "command": self.command,
                "results_dir": str(self.results), "reports_dir": str(self.reports),
                "families": list(self.families),
                "results_dirs": {family: str(root) for family, root in self.result_roots.items()},
                "reports_dirs": {family: str(root) for family, root in self.report_roots.items()},
                "output_roots": [{"area": area, "path": str(root)} for area, root in roots],
                "stages": stages, "artifacts": artifacts,
                "checksum_note": "SHA256SUMS excludes session manifests/checksums and unfinished .tmp files; empty means no artifacts in this root."}
        if error:
            meta["error"] = error
        meta['duration_seconds'] = (None if status == 'running' else
            max(0, (datetime.fromisoformat(meta['finished_at']) - datetime.fromisoformat(self.started_at)).total_seconds()))
        from report_module.catalog import context_for
        meta["context"] = {family: context_for(family, root, meta) for family, root in self.result_roots.items()}
        if len(self.families) == 1:
            meta.update(meta["context"][self.families[0]])
        for area, root in roots:
            root.mkdir(parents=True, exist_ok=True)
            atomic_json(root / MANIFEST, meta)
            lines = []
            for item in artifacts:
                path = Path(item["path"])
                if path.is_relative_to(root):
                    relative = path.relative_to(root).as_posix()
                    escaped = "\\" in relative or "\n" in relative
                    relative = relative.replace("\\", "\\\\").replace("\n", "\\n")
                    lines.append(("\\" if escaped else "") + item["sha256"] + "  " + relative + "\n")
            atomic_text(root / CHECKSUMS, "".join(lines))

    def finish(self, exit_code):
        stages = [json.loads(path.read_text(encoding="utf-8"))
                  for path in sorted((self.results / "stages").glob("*.meta.json"))]
        stages.sort(key=lambda stage: stage["started_at"])
        extra = {value for stage in stages for value in stage.get("extra_output_dirs", [])}
        extra.update(str(path) for path in self.extra_dirs)
        status = "success" if exit_code == 0 else "partial" if exit_code == 3 else "error"
        try:
            artifacts = self.artifacts(self.roots(extra))
        except OSError as exc:
            self.write_manifests("error", 1, stages, [], error=str(exc), extra=extra)
            raise
        self.write_manifests(status, exit_code, stages, artifacts, extra=extra)
        from report_module.catalog import refresh_catalogs
        refresh_catalogs()


def session():
    global _current
    if _current is None:
        _current = Session((_stage or {}).get("kind", "manual"),
                           join=os.environ.get("THESIS_SESSION_MANAGED") == "1")
    return _current


def result_path(family, *parts):
    active = session()
    if family not in active.result_roots:
        raise ValueError("Loại kết quả không thuộc phiên hiện tại: " + family)
    return active.result_roots[family].joinpath(*parts)


def report_path(family, *parts):
    active = session()
    if family not in active.report_roots:
        raise ValueError("Loại báo cáo không thuộc phiên hiện tại: " + family)
    return active.report_roots[family].joinpath(*parts)


def output_directory(path):
    """Custom bases receive the timestamp too; current-session paths stay exact."""
    active = session()
    path = Path(path).expanduser().resolve()
    if any(path.is_relative_to(root) for root in (*active.result_roots.values(), *active.report_roots.values())):
        return path
    for root in active.extra_dirs:
        if path.is_relative_to(root):
            return path
    for parent in (path, *path.parents):
        if parent.name == active.session_id:
            active.extra_dirs.add(parent)
            return path
    scoped = path / active.session_id
    if scoped in active.extra_dirs:
        return scoped
    if scoped.exists():
        raise FileExistsError("Từ chối dùng lại thư mục đầu ra: " + str(scoped))
    active.extra_dirs.add(scoped)
    return scoped


def output_file(path):
    path = Path(path).expanduser().resolve()
    return output_directory(path.parent) / path.name


def ensure_new_files(*paths):
    seen = set()
    for path in paths:
        if path is None:
            continue
        path = Path(path).resolve()
        if path.name in {MANIFEST, CHECKSUMS}:
            raise ValueError("Tên file được dành cho metadata phiên: " + path.name)
        if path in seen:
            raise ValueError("Các đầu ra bị trùng đường dẫn: " + str(path))
        seen.add(path)
        if path.exists():
            raise FileExistsError("Từ chối ghi đè đầu ra đã có: " + str(path))


def record_inputs(*paths):
    if _stage is None:
        return
    session()
    for value in paths:
        if value is None:
            continue
        path = Path(value).expanduser().resolve()
        if path.is_file() and str(path) not in {item["path"] for item in _stage["inputs"]}:
            _stage["inputs"].append({"path": str(path), "sha256": digest(path), "bytes": path.stat().st_size})


def legacy_parts(family, parts):
    if family == "k8s":
        if parts[:1] == ("raw",):
            return ("cluster", "raw", "trivy", *parts[1:])
        return ("cluster", *parts)
    if family == "kube-hunter":
        return ("cluster", parts[0], "kube-hunter", *parts[1:]) if parts else ("cluster", "raw", "kube-hunter")
    return (family, *parts)


def latest_result_dir(family, *parts):
    """Prefer the new family/session layout; preserve legacy evidence as read-only input."""
    if os.environ.get("THESIS_SESSION_MANAGED") == "1" and (_current is None or not _current.owns):
        active = session()
        if family not in active.result_roots:
            raise ValueError("Loại đầu vào không thuộc phiên hiện tại: " + family)
        return active.result_roots[family].joinpath(*parts)
    base = RESULTS_DIR / family
    if base.is_dir():
        candidates = sorted((root for root in base.iterdir()
                             if root.is_dir() and SESSION_PATTERN.fullmatch(root.name)), reverse=True)
        for root in candidates:
            candidate = root.joinpath(*parts)
            if not candidate.is_dir():
                continue
            if any(path.is_file() for path in candidate.rglob("*")):
                return candidate
            # Report-only sessions have empty raw directories. Failed scans must
            # still win over older successful evidence, even when no JSON exists.
            try:
                kind = json.loads((root / MANIFEST).read_text(encoding="utf-8")).get("kind")
            except (OSError, ValueError):
                return candidate
            if (kind in SCAN_KINDS or (parts[:1] == ("normalized",)
                    and (str(kind).startswith("normalize-") or kind == "report-kube-hunter"))):
                return candidate
    old_parts = legacy_parts(family, parts)
    if RESULTS_DIR.is_dir():
        old_sessions = sorted((root for root in RESULTS_DIR.iterdir()
                               if root.is_dir() and SESSION_PATTERN.fullmatch(root.name)), reverse=True)
        for root in old_sessions:
            candidate = root.joinpath(*old_parts)
            if candidate.is_dir():
                return candidate
    return RESULTS_DIR.joinpath(*old_parts)


def session_entrypoint(kind):
    """Fresh session for a standalone command; a stage for a shell pipeline."""
    def decorate(function):
        @wraps(function)
        def run(*args, **kwargs):
            global _current, _stage
            old_current, old_stage = _current, _stage
            old_env = {key: os.environ.get(key) for key in ENV_KEYS}
            _current = None
            _stage = {"schema": "output-stage/1", "kind": kind, "started_at": now_iso(),
                      "command": list(sys.argv), "inputs": []}
            code = 1
            started_clock = time.monotonic()
            try:
                if os.environ.get("THESIS_SESSION_MANAGED") == "1":
                    session()
                code = function(*args, **kwargs)
                code = 0 if code is None else code
                return code
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else 1
                raise
            except KeyboardInterrupt:
                code = 130
                raise
            except (OSError, ValueError) as exc:
                code = 1
                print("[ERROR] Phiên đầu ra: " + str(exc), file=sys.stderr)
                return code
            finally:
                try:
                    if _current is not None:
                        _stage.update(session_id=_current.session_id, run_id=_current.run_id,
                                      duration_seconds=round(time.monotonic() - started_clock, 6),
                                      finished_at=now_iso(), exit_code=code,
                                      status="success" if code == 0 else "partial" if code == 3 else "error",
                                      extra_output_dirs=sorted(str(path) for path in _current.extra_dirs))
                        atomic_json(_current.results / "stages" / (uuid.uuid4().hex + ".meta.json"), _stage)
                        if _current.owns:
                            _current.finish(code)
                            print("Session: " + _current.session_id, file=sys.stderr)
                finally:
                    _current, _stage = old_current, old_stage
                    for key, value in old_env.items():
                        if value is None:
                            os.environ.pop(key, None)
                        else:
                            os.environ[key] = value
        return run
    return decorate


def main():
    if len(sys.argv) >= 3 and sys.argv[1] == "begin":
        active = Session(sys.argv[2], command=sys.argv[3:] or None)
        for key, value in active.export().items():
            print("export " + key + "=" + shlex.quote(value))
        return 0
    if len(sys.argv) == 3 and sys.argv[1] == "file":
        print(output_file(sys.argv[2]))
        return 0
    if len(sys.argv) == 3 and sys.argv[1] == "finish":
        Session("pipeline", join=True).finish(int(sys.argv[2]))
        return 0
    print("Usage: sessions.py begin KIND [COMMAND ...] | finish EXIT_CODE", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
