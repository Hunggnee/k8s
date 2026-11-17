"""Output-session integration tests with offline scanner/renderer stubs.

Test workspaces are removed after each test. No real scanner or cluster runs.
"""
import csv
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
STUB = r'''
import json
import os
from pathlib import Path
import sys
import time
name = Path(sys.argv[0]).name
args = sys.argv[1:]
failure = os.environ.get("SESSION_TEST_FAIL", "")
def emit(value):
    print(json.dumps(value))
if name == "trivy":
    if failure == "soft-scan" and args[0] not in ("version", "--version"):
        print("WARN unable to inspect one target", file=sys.stderr)
    if args and args[0] in ("version", "--version"):
        emit({"Version": "test", "VulnerabilityDB": {"UpdatedAt": "2026-11-13T00:00:00Z"}})
    elif failure == "scan":
        print("simulated scan failure", file=sys.stderr)
        sys.exit(9)
    elif args[0] in ("image", "k8s"):
        time.sleep(float(os.environ.get("SESSION_TEST_DELAY", "0")))
        output = Path(args[args.index("--output") + 1])
        if args[0] == "image":
            payload = {"SchemaVersion": 2, "ArtifactType": "container_image", "ArtifactName": args[-1],
                       "Metadata": {"ImageID": "sha256:" + "a" * 64, "OS": {"Family": "alpine", "Name": "3.20"}},
                       "Results": [{"Target": "alpine", "Class": "os-pkgs", "Type": "alpine",
                                    "Vulnerabilities": [], "Secrets": []}]}
        else:
            payload = {"ClusterName": "test-cluster", "Resources": [
                {"Kind": "NodeInfo", "Name": "node-a", "Results": [
                    {"Target": "node-a", "MisconfSummary": {"Successes": 1, "Failures": 0},
                     "Misconfigurations": []}]}]}
        if args[0] == 'k8s' and failure == 'collector-missing':
            payload = {'ClusterName':'test-cluster', 'Resources':[{'Kind':'Node','Name':'node-a','Results':[]}]}
        output.write_text(json.dumps(payload), encoding="utf-8")
    else:
        if args[0] == 'config' and failure == 'manifest-config':
            print('simulated config error', file=sys.stderr)
            sys.exit(7)
        field = "Secrets" if "secret" in args else "Misconfigurations"
        emit({"SchemaVersion": 2, "Results": [{"Target": str(args[-1]), field: []}]})
elif name == "kubesec":
    if args and args[0] == "scan":
        emit([{"object": "Pod/example", "valid": True, "score": 0,
               "scoring": {"passed": [], "advise": [], "critical": []}}])
    else:
        print("kubesec test")
elif name == "kubectl":
    if args[:2] == ["config", "current-context"]:
        print("test-cluster")
    elif "nodes" in args:
        if "json" in args:
            emit({"items": [{"metadata": {"name": "node-a"}}]})
        else:
            print("node-a Ready")
    elif "namespace" in args:
        sys.exit(1)
    else:
        print("")
elif name == "kube-hunter":
    if failure == "soft-scan":
        print("WARN failed to inspect one endpoint", file=sys.stderr)
    ip = args[args.index("--remote") + 1]
    if failure == "hunter-worker" and ip == "192.168.10.30":
        print("simulated worker failure", file=sys.stderr)
        sys.exit(7)
    if failure == 'hunter-inconclusive':
        emit({'nodes':[], 'services':[], 'vulnerabilities':[]})
        sys.exit(0)
    emit({"nodes": [{"location": ip, "type": "Node"}],
          "services": [{"location": ip + ":6443", "service": "API"}], "vulnerabilities": []})
elif name == "weasyprint":
    if failure == "pdf":
        print("simulated renderer failure", file=sys.stderr)
        sys.exit(8)
    Path(args[-1]).write_bytes(b"%PDF-1.4\nstub test renderer\n%%EOF\n")
else:
    raise SystemExit("unexpected stub command")
'''


class OutputSessions(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="thesis-session-test-")
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.project = self.work / "project with spaces"
        self.project.mkdir()
        for folder in ("scanners", "report_module", "scripts", "fixtures", "tools"):
            shutil.copytree(ROOT / folder, self.project / folder,
                            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        health = self.project / "health_check.sh"
        health.write_text((ROOT / "health_check.sh").read_text().replace(
            "/tmp/thesis_run_all.lock", str(self.work / "health-check.lock")), encoding="utf-8")
        (self.project / "manifests").mkdir()
        shutil.copy2(ROOT / "fixtures/baseline-secure-pod.yaml",
                     self.project / "manifests/example.yaml")
        self.bin = self.work / "bin"
        self.bin.mkdir()
        for name in ("trivy", "kubectl", "kubesec", "kube-hunter", "weasyprint"):
            path = self.bin / name
            path.write_text("#!" + sys.executable + "\n" + STUB, encoding="utf-8")
            path.chmod(0o700)
        self.env = {key: value for key, value in os.environ.items()
                    if not key.startswith("THESIS_") and key not in ("SESSION_TEST_FAIL", "KH_MASTER_IP", "KH_WORKER_IP")}
        self.env.update(PATH=str(self.bin) + os.pathsep + os.environ["PATH"],
                        PYTHONDONTWRITEBYTECODE="1", KEEP_RUNS="0")

    def command(self, *args, expected=0, fail=None):
        env = dict(self.env)
        if fail:
            env["SESSION_TEST_FAIL"] = fail
        proc = subprocess.run(list(args), cwd=self.project, env=env,
                              text=True, capture_output=True, timeout=45)
        self.assertEqual(proc.returncode, expected, proc.stdout + "\n" + proc.stderr)
        return proc

    def pipeline(self, name, *args, **kwargs):
        return self.command("bash", str(self.project / "scripts" / name), *args, **kwargs)

    def sessions(self):
        root = self.project / "results"
        return sorted(path for path in root.glob("*/*")
                      if (path / "session.meta.json").is_file()
                      and json.loads((path / "session.meta.json").read_text())["results_dir"] == str(path))

    def report_dir(self, result):
        return self.project / "reports" / result.parent.name / result.name

    def snapshot(self, root):
        return {str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
                for path in root.rglob("*") if path.is_file()}

    def verify_session(self, result, status="success"):
        metadata = json.loads((result / "session.meta.json").read_text())
        self.assertEqual(metadata["status"], status)
        report = self.report_dir(result)
        self.assertEqual(metadata, json.loads((report / "session.meta.json").read_text()))
        self.assertRegex(result.name, r"^\d{8}-\d{6}-\d{6}Z-[0-9a-f]{8}$")
        self.assertTrue(metadata["finished_at"])
        self.assertTrue(metadata["stages"])
        self.assertIn(result.parent.name, ("image", "manifest", "k8s", "kube-hunter"))
        self.assertTrue((result / "raw").is_dir())
        self.assertTrue((result / "normalized").is_dir())
        self.assertEqual(metadata["schema"], "output-session/2")
        for stage in metadata["stages"]:
            self.assertEqual(stage["run_id"], metadata["run_id"])
            self.assertEqual(stage["session_id"], result.name)
        for artifact in metadata["artifacts"]:
            path = Path(artifact["path"])
            self.assertEqual(artifact["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
            self.assertEqual(artifact["bytes"], path.stat().st_size)
        for root in (Path(item["path"]) for item in metadata["output_roots"]):
            if not (root / "SHA256SUMS").read_text().strip():
                self.assertFalse(any(Path(item["path"]).is_relative_to(root) for item in metadata["artifacts"]))
                continue
            checked = subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=root,
                                     capture_output=True, text=True)
            self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)
        for sidecar in list(result.rglob("*.meta.json")) + list(report.rglob("*.pdf.meta.json")):
            document = json.loads(sidecar.read_text())
            if document.get('schema') == 'pdf-render/1':
                self.assertEqual(document['session_run_id'], metadata['run_id'])
                self.assertEqual(document['pdf_render_id'], document['run_id'])
                self.assertNotEqual(document['run_id'], metadata['run_id'])
            elif "run_id" in document:
                self.assertEqual(document["run_id"], metadata["run_id"])
        return metadata

    def test_each_pipeline_repeated_preserves_all_previous_bytes(self):
        for script, args in (("run_image.sh", ("example:test",)), ("run_manifest.sh", ()),
                             ("run_k8s.sh", ()), ("run_kube_hunter.sh", ())):
            with self.subTest(script=script):
                before = set(self.sessions())
                self.pipeline(script, *args)
                first = next(iter(set(self.sessions()) - before))
                self.verify_session(first)
                report = self.report_dir(first)
                saved = self.snapshot(first), self.snapshot(report)
                self.pipeline(script, *args)
                second = next(iter(set(self.sessions()) - before - {first}))
                self.verify_session(second)
                self.assertEqual(saved, (self.snapshot(first), self.snapshot(report)))
                self.assertTrue(list(report.rglob("*.pdf")))
                self.assertTrue(list((first / "raw").rglob("*.json")))
                self.assertTrue(list((first / "normalized").glob("*.json")))
                self.assertFalse(any(path.name == first.name for path in first.rglob("*")))

    def test_standalone_report_regeneration_creates_new_sessions(self):
        self.pipeline("run_image.sh", "example:test")
        source = self.sessions()[0]
        raw = next(path for path in source.glob("raw/trivy/*.json") if not path.name.endswith(".meta.json"))
        saved = self.snapshot(source)
        for _ in range(2):
            before = set(self.sessions())
            self.command(sys.executable, "-B", "report_module/generators/report_image.py",
                         "--json", str(raw), "--no-pdf")
            new = next(iter(set(self.sessions()) - before))
            meta = self.verify_session(new)
            self.assertIn(str(raw), {item["path"] for stage in meta["stages"] for item in stage["inputs"]})
        self.assertEqual(saved, self.snapshot(source))

    def test_explicit_output_paths_are_scoped_and_share_one_timestamp(self):
        self.pipeline("run_kube_hunter.sh", "--ip", "192.0.2.1",
                      "--output", str(self.project / "custom" / "named.json"))
        result = self.sessions()[0]
        custom = self.project / "custom" / result.name / "named.json"
        self.assertTrue(custom.is_file())
        self.assertFalse((self.project / "custom/named.json").exists())
        meta = self.verify_session(result)
        self.assertIn(str(custom), {item["path"] for item in meta["artifacts"]})
        self.assertEqual(len(list((self.project / "custom").rglob("named.json"))), 1)

    def test_standalone_explicit_report_and_csv_share_custom_folder(self):
        self.pipeline("run_image.sh", "example:test")
        raw = next(path for path in self.sessions()[0].glob("raw/trivy/*.json")
                   if not path.name.endswith(".meta.json"))
        before = set(self.sessions())
        self.command(sys.executable, "-B", "report_module/generators/report_image.py",
                     "--json", str(raw), "--output", str(self.project / "custom/named.html"),
                     "--csv", str(self.project / "custom/all.csv"))
        result = next(iter(set(self.sessions()) - before))
        self.verify_session(result)
        self.assertTrue((self.project / "custom" / result.name / "named.html").is_file())
        self.assertTrue((self.project / "custom" / result.name / "all.csv").is_file())

    def test_pdf_failure_is_saved_without_changing_previous_session(self):
        self.pipeline("run_image.sh", "example:test")
        old = self.sessions()[0]
        saved = self.snapshot(old), self.snapshot(self.report_dir(old))
        self.pipeline("run_image.sh", "example:test", fail="pdf", expected=1)
        new = next(path for path in self.sessions() if path != old)
        self.verify_session(new, "error")
        report = self.report_dir(new)
        self.assertFalse(list(report.rglob("*.pdf")))
        self.assertTrue(list(report.rglob("*.html")))
        self.assertEqual(saved, (self.snapshot(old), self.snapshot(self.report_dir(old))))

    def test_failed_scan_and_partial_hunter_have_their_own_metadata(self):
        self.pipeline("run_image.sh", "example:test", fail="scan", expected=1)
        self.verify_session(self.sessions()[0], "error")
        self.pipeline("run_kube_hunter.sh", fail="hunter-worker", expected=3)
        partial = next(path for path in self.sessions()
                       if json.loads((path / "session.meta.json").read_text())["kind"] == "kube-hunter")
        self.verify_session(partial, "partial")
        self.assertTrue(list((self.report_dir(partial)).rglob("*.pdf")))

    def test_health_check_keeps_json_and_pdf_in_matching_split_roots(self):
        self.command("bash", "health_check.sh")
        result = self.sessions()[0]
        self.verify_session(result)
        history = self.project / "history" / result.name
        self.assertTrue((history / "metadata.txt").is_file())
        self.assertTrue((history / "SHA256SUMS").is_file())
        self.assertFalse(list(history.rglob("*.pdf")))
        self.assertEqual(result.parent.name, "k8s")
        self.assertTrue((result / "raw/trivy-k8s.json").is_file())
        hunter = self.project / "results/kube-hunter" / result.name
        self.assertTrue((hunter / "raw/kube-hunter-master.json").is_file())
        self.assertTrue((hunter / "normalized/kube-hunter.normalized.json").is_file())
        self.assertEqual(json.loads((result / "session.meta.json").read_text()),
                         json.loads((hunter / "session.meta.json").read_text()))
        self.assertTrue(list((self.report_dir(result)).rglob("*.pdf")))


    def test_standalone_scanners_create_session_outputs(self):
        commands = [
            ("scanners/scan_image.py", "example:test"),
            ("scanners/scan_manifest.py",),
            ("scanners/cluster/scan_trivy_k8s.py",),
            ("scanners/cluster/scan_kube_hunter.py",),
        ]
        for args in commands:
            before = set(self.sessions())
            self.command(sys.executable, "-B", *args)
            new = next(iter(set(self.sessions()) - before))
            self.verify_session(new)
            self.assertTrue(list(new.rglob("*.json")))

    def test_report_defaults_select_matching_latest_family(self):
        self.pipeline("run_manifest.sh")
        self.pipeline("run_k8s.sh")
        self.pipeline("run_kube_hunter.sh")
        for name in ("report_manifest.py", "report_k8s.py", "report_kube_hunter.py"):
            before = set(self.sessions())
            self.command(sys.executable, "-B", "report_module/generators/" + name, "--no-pdf")
            new = next(iter(set(self.sessions()) - before))
            self.verify_session(new)
            self.assertTrue(list((self.report_dir(new)).rglob("*.html")))
            self.command(sys.executable, "-B", "report_module/generators/" + name, "--no-pdf")

    def test_processing_id_matches_session_without_replacing_original_scan_id(self):
        self.pipeline("run_image.sh", "example:test")
        original = self.sessions()[0]
        original_meta = json.loads((original / "session.meta.json").read_text())
        raw = next(path for path in original.glob("raw/trivy/*.json")
                   if not path.name.endswith(".meta.json"))
        before = set(self.sessions())
        self.command(sys.executable, "-B", "report_module/generators/report_image.py",
                     "--json", str(raw), "--save-normalized", str(self.project / "derived/value.normalized.json"),
                     "--no-pdf")
        new = next(iter(set(self.sessions()) - before))
        meta = self.verify_session(new)
        normalized = json.loads((self.project / "derived" / new.name / "value.normalized.json").read_text())
        self.assertEqual(normalized["run_id"], original_meta["run_id"])
        self.assertNotEqual(normalized["normalization"]["processing_run_id"], meta["run_id"])
        self.assertEqual(normalized["normalization"]["session_run_id"], meta["run_id"])

    def test_concurrent_same_target_pipelines_have_distinct_sessions(self):
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(self.pipeline, "run_image.sh", "example:test") for _ in range(2)]
            for future in futures:
                future.result()
        self.assertEqual(len(self.sessions()), 2)
        for path in self.sessions():
            self.verify_session(path)


    def test_duplicate_output_names_are_rejected_before_overwriting(self):
        self.pipeline("run_image.sh", "example:test")
        raw = next(path for path in self.sessions()[0].glob("raw/trivy/*.json")
                   if not path.name.endswith(".meta.json"))
        before = set(self.sessions())
        proc = self.command(sys.executable, "-B", "report_module/generators/report_image.py",
                            "--json", str(raw), "--output", str(self.project / "custom/duplicate.html"),
                            "--csv", str(self.project / "custom/duplicate.html"), expected=1)
        self.assertIn("trùng", proc.stderr)
        new = next(iter(set(self.sessions()) - before))
        self.verify_session(new, "error")
        self.assertFalse((self.project / "custom" / new.name / "duplicate.html").exists())


    def test_hunter_normalized_references_raw_and_records_partial_coverage(self):
        self.pipeline("run_kube_hunter.sh", fail="hunter-worker", expected=3)
        result = self.sessions()[0]
        self.assertEqual(result.parent.name, "kube-hunter")
        payload = json.loads((result / "normalized/kube-hunter.normalized.json").read_text())
        meta = self.verify_session(result, "partial")
        self.assertEqual(payload["schema"], "kube-hunter-normalized/1")
        self.assertEqual(payload["session_id"], result.name)
        self.assertNotEqual(payload["processing_run_id"], meta["run_id"])
        self.assertEqual(payload["summary"]["missing_targets"], 1)
        self.assertEqual(payload["summary"]["targets"], 2)
        master = next(item for item in payload["source_files"] if item["path"].endswith("master.json"))
        self.assertEqual(master["sha256"], hashlib.sha256(Path(master["path"]).read_bytes()).hexdigest())
        worker = next(item for item in payload["source_files"] if item["path"].endswith("worker.json"))
        self.assertFalse(worker["available"])
        self.assertTrue(worker["metadata_sha256"])

    def test_latest_failed_scan_prevents_falling_back_to_previous_normalized(self):
        self.pipeline("run_k8s.sh")
        old = self.sessions()[0]
        before = self.snapshot(old)
        self.pipeline("run_k8s.sh", fail="scan", expected=1)
        self.command(sys.executable, "-B", "report_module/generators/report_k8s.py", "--no-pdf", expected=1)
        self.assertEqual(before, self.snapshot(old))

    def test_previous_layouts_remain_readable_without_moving_evidence(self):
        sid = "20261113-000000-000000Z-aaaaaaaa"
        previous = self.project / "results" / sid / "cluster/raw/trivy"
        previous.mkdir(parents=True)
        payload = previous / "trivy-k8s.json"
        payload.write_text("{}")
        proc = self.command(sys.executable, "-B", "-c",
                            'from report_module.sessions import latest_result_dir; print(latest_result_dir("k8s", "raw"))')
        self.assertEqual(proc.stdout.strip(), str(previous))
        self.assertEqual(payload.read_text(), "{}")
        flat = self.project / "results/cluster/raw/kube-hunter"
        flat.mkdir(parents=True)
        (flat / "kube-hunter-master.json").write_text("{}")
        proc = self.command(sys.executable, "-B", "-c",
                            'from report_module.sessions import latest_result_dir; print(latest_result_dir("kube-hunter", "raw"))')
        self.assertEqual(proc.stdout.strip(), str(flat))


    def test_all_report_navigation_links_exist_and_metadata_is_in_appendix(self):
        from html.parser import HTMLParser
        from urllib.parse import unquote, urlsplit
        class Document(HTMLParser):
            def __init__(self):
                super().__init__()
                self.links, self.ids = [], set()
            def handle_starttag(self, tag, attrs):
                values = dict(attrs)
                if "id" in values:
                    self.ids.add(values["id"])
                if tag == "a" and "href" in values:
                    self.links.append(values["href"])
        cases = (("run_image.sh", ("example:test",), "Phụ lục C", "SHA-256 JSON thô"),
                 ("run_manifest.sh", (), "Phụ lục E", "Metadata và bằng chứng"),
                 ("run_k8s.sh", (), "Phụ lục D", "SHA-256 JSON"),
                 ("run_kube_hunter.sh", (), "Phụ lục B", "SHA-256 JSON"))
        for script, args, appendix, detail in cases:
            before = set(self.sessions())
            self.pipeline(script, *args)
            result = next(iter(set(self.sessions()) - before))
            page = next(self.report_dir(result).glob("*.html"))
            text = page.read_text()
            document = Document()
            document.feed(text)
            self.assertIn('aria-label="Mục lục báo cáo"', text)
            for href in document.links:
                url = urlsplit(href)
                if url.scheme or url.netloc:
                    continue
                if url.path:
                    self.assertTrue((page.parent / unquote(url.path)).exists(), href)
                elif url.fragment:
                    self.assertIn(unquote(url.fragment), document.ids)
            if script != "run_manifest.sh":
                import re
                heading = re.search(r"<h2[^>]*>" + appendix + r"[^<]*</h2>", text)
                self.assertIsNotNone(heading)
                self.assertGreater(text.index(detail), heading.start())
                self.assertIn('class="scan-status"', text)
            else:
                self.assertEqual(len(list(self.report_dir(result).glob("*.csv"))), 3)
            self.verify_session(result)

    def test_catalog_targets_scopes_and_ignored_legacy_labels(self):
        import csv
        self.env["THESIS_VARIANT"] = "REMOVED_VARIANT_MARKER"
        self.env["THESIS_EXPERIMENT_ID"] = "REMOVED_EXPERIMENT_MARKER"
        self.pipeline("run_manifest.sh")
        old = self.sessions()[0]
        old_snapshot = self.snapshot(old)
        self.pipeline("run_manifest.sh", "fixtures/baseline-secure-pod.yaml")
        with (self.project / "reports/manifest/index.csv").open(encoding="utf-8-sig") as stream:
            rows = list(csv.DictReader(stream))
        self.assertEqual(len(rows), 2)
        self.assertEqual({row["scope"] for row in rows}, {"all-manifests", "single-manifest"})
        for row in rows:
            self.assertNotIn("variant", row)
            self.assertNotIn("experiment_id", row)
            metadata = json.loads((self.project / "reports/manifest" / row["metadata"]).read_text())
            self.assertNotIn("variant", metadata)
            self.assertNotIn("experiment_id", metadata)
        page = (self.project / "reports/manifest/index.html").read_text()
        self.assertNotIn("Đợt / nhãn", page)
        self.assertNotIn("REMOVED_VARIANT_MARKER", page)
        self.assertNotIn("REMOVED_EXPERIMENT_MARKER", page)
        self.assertTrue(all("+07:00" in row["started_at_local"] for row in rows))
        self.assertEqual(old_snapshot, self.snapshot(old))
        self.assertTrue((self.project / "reports/index.html").is_file())
        self.assertTrue((self.project / "results/index.csv").is_file())
        for row in rows:
            self.assertTrue((self.project / "reports/manifest" / row["metadata"]).is_file())

    def test_rebuilt_report_catalog_records_source_session(self):
        import csv
        self.pipeline("run_image.sh", "example:test")
        old = self.sessions()[0]
        raw = next(path for path in (old / "raw").rglob("*.json") if not path.name.endswith(".meta.json"))
        self.command(sys.executable, "-B", "report_module/generators/report_image.py",
                     "--json", str(raw), "--no-pdf")
        with (self.project / "reports/image/index.csv").open(encoding="utf-8-sig") as stream:
            rows = list(csv.DictReader(stream))
        generated = next(row for row in rows if row["mode"] == "report")
        self.assertEqual(generated["source_session_id"], old.name)
        self.assertEqual(generated["target"], "example:test")
        self.assertIn(old.name, generated["raw_dir"])
        self.assertIn(old.name, generated["normalized_dir"])


    def cron_venv(self):
        import shlex
        venv = self.work / "cron venv"
        commands = venv / "bin"
        commands.mkdir(parents=True)
        python = commands / "python3"
        python.write_text("#!/bin/sh\nexec " + shlex.quote(sys.executable) + ' "$@"\n',
                          encoding="utf-8")
        python.chmod(0o700)
        for name in ("kube-hunter", "weasyprint"):
            shutil.copy2(self.bin / name, commands / name)
        (commands / "activate").write_text(
            "export VIRTUAL_ENV=" + shlex.quote(str(venv)) + "\n"
            'export PATH="$VIRTUAL_ENV/bin:$PATH"\n'
            "unset PYTHONHOME\n", encoding="utf-8")
        self.env["HEALTH_CHECK_VENV"] = str(venv)
        return venv

    def assert_cron_venv_used(self, proc, venv):
        self.assertIn("Venv cron: " + str(venv), proc.stdout)
        self.assertIn("python3=" + str(venv / "bin/python3"), proc.stdout)
        result = self.sessions()[0]
        self.verify_session(result)
        hunter = self.project / "results/kube-hunter" / result.name
        sidecar = json.loads((hunter / "raw/kube-hunter-master.meta.json").read_text())
        self.assertEqual(sidecar["executable"], str(venv / "bin/kube-hunter"))
        pdf = json.loads((self.project / "reports/kube-hunter" / result.name
                          / "kube_hunter_report.pdf.meta.json").read_text())
        self.assertEqual(pdf["renderer_executable"], str(venv / "bin/weasyprint"))

    def test_health_cron_flag_prioritizes_venv_tools(self):
        venv = self.cron_venv()
        proc = self.command("bash", "health_check.sh", "--cron")
        self.assert_cron_venv_used(proc, venv)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Cron ancestry uses /proc")
    def test_health_detects_cron_ancestor_through_shell(self):
        venv = self.cron_venv()
        # Only name this test subprocess CRON; every scanner/renderer remains a stub.
        launcher = ("import ctypes, subprocess, sys; "
                    "assert ctypes.CDLL(None).prctl(15, b'CRON', 0, 0, 0) == 0; "
                    "sys.exit(subprocess.call(sys.argv[1:]))")
        proc = self.command(sys.executable, "-c", launcher, "bash", "-c",
                            "bash health_check.sh; exit $?")
        self.assert_cron_venv_used(proc, venv)

    def test_health_missing_cron_venv_fails_before_session(self):
        self.env["HEALTH_CHECK_VENV"] = str(self.work / "missing venv")
        proc = self.command("bash", "health_check.sh", "--cron", expected=1)
        self.assertIn("Venv cho cron không hợp lệ", proc.stderr)
        self.assertFalse((self.project / "results").exists())
        self.assertFalse((self.project / "history").exists())

    def test_health_manual_run_keeps_shell_environment(self):
        self.env["HEALTH_CHECK_VENV"] = str(self.work / "missing venv")
        proc = self.command("bash", "health_check.sh")
        self.assertNotIn("Venv cron:", proc.stdout)
        self.verify_session(self.sessions()[0])

    def test_health_lock_skips_overlap_then_allows_next_schedule(self):
        import fcntl
        lock = self.project / 'logs/health-check.lock'
        lock.parent.mkdir()
        with lock.open('a') as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            proc = self.command('bash', 'health_check.sh')
            self.assertIn('SKIP', proc.stdout)
            self.assertEqual(self.sessions(), [])
        self.command('bash', 'health_check.sh')
        self.verify_session(self.sessions()[0])

    def test_two_simultaneous_health_checks_only_scan_once(self):
        import time
        env = dict(self.env, SESSION_TEST_DELAY='1.2')
        first = subprocess.Popen(['bash', 'health_check.sh'], cwd=self.project, env=env, text=True,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        deadline = time.monotonic() + 10
        while not list((self.project / 'results').glob('k8s/*/session.meta.json')):
            if first.poll() is not None or time.monotonic() > deadline:
                self.fail('First mocked health-check did not start')
            time.sleep(0.02)
        second = self.command('bash', 'health_check.sh')
        self.assertIn('SKIP', second.stdout)
        stdout, stderr = first.communicate(timeout=45)
        self.assertEqual(first.returncode, 0, stdout + stderr)
        self.assertEqual(len(self.sessions()), 1)
        self.verify_session(self.sessions()[0])

    def test_failed_health_session_kept_and_next_schedule_recovers(self):
        self.command('bash', 'health_check.sh', fail='scan', expected=1)
        failed = self.sessions()[0]
        saved = self.snapshot(failed)
        self.verify_session(failed, 'error')
        self.assertTrue((self.project / 'history' / failed.name / 'session.meta.json').is_file())
        self.command('bash', 'health_check.sh')
        new = next(p for p in self.sessions() if p != failed)
        self.verify_session(new)
        self.assertEqual(self.snapshot(failed), saved)

    def test_health_retention_keeps_raw_and_recovery_metadata(self):
        self.env['KEEP_RUNS'] = '1'
        self.command('bash', 'health_check.sh')
        old = self.sessions()[0]
        saved = self.snapshot(old)
        self.command('bash', 'health_check.sh')
        histories = list((self.project / 'history').iterdir())
        self.assertEqual(len(histories), 1)
        self.assertFalse((self.project / 'history' / old.name).exists())
        self.assertEqual(self.snapshot(old), saved)
        self.assertTrue((old / 'raw/trivy-k8s.json').is_file())

    def test_missing_collector_and_manifest_failure_propagate_partial(self):
        for script, failure in (('run_k8s.sh', 'collector-missing'), ('run_manifest.sh', 'manifest-config'),
                                ('run_kube_hunter.sh', 'hunter-inconclusive')):
            before = set(self.sessions())
            self.pipeline(script, fail=failure, expected=3)
            new = next(iter(set(self.sessions()) - before))
            self.verify_session(new, 'partial')
            self.assertTrue(list(self.report_dir(new).glob('*.html')))
        self.command('bash', 'health_check.sh', fail='collector-missing', expected=3)


    def test_soft_failures_with_zero_tool_exit_propagate_partial_all_pipelines(self):
        for script, args in (('run_image.sh', ('example:test',)), ('run_manifest.sh', ()),
                             ('run_k8s.sh', ()), ('run_kube_hunter.sh', ())):
            before = set(self.sessions())
            self.pipeline(script, *args, fail='soft-scan', expected=3)
            new = next(iter(set(self.sessions()) - before))
            self.verify_session(new, 'partial')
            self.assertTrue(list(self.report_dir(new).glob('*.pdf')))
            if script == 'run_kube_hunter.sh':
                normalized = json.loads((new / 'normalized/kube-hunter.normalized.json').read_text())
                metadata = json.loads((new / 'session.meta.json').read_text())
                self.assertEqual(normalized['summary']['missing_targets'], 0)
                self.assertEqual(normalized['status'], 'partial')
                self.assertEqual(normalized['coverage']['status'], 'partial')
                self.assertEqual(metadata['scan_status'], 'partial')
                with (self.project / 'results/index.csv').open(encoding='utf-8-sig', newline='') as stream:
                    index = next(row for row in csv.DictReader(stream) if row['session_id'] == new.name)
                self.assertEqual((index['status'], index['scan_status'], index['coverage']), ('partial', 'partial', 'partial'))

    def test_help_and_validate_create_no_output_session(self):
        self.command(sys.executable, "-B", "scanners/scan_image.py", "--help")
        self.command(sys.executable, "-B", "report_module/generators/report_k8s.py", "--help")
        self.command(sys.executable, "-B", "report_module/normalize/normalize_k8s.py", "--validate")
        self.assertFalse((self.project / "results").exists())
        self.assertFalse((self.project / "reports").exists())


if __name__ == "__main__":
    unittest.main()
