"""Focused checks for navigation, CSV evidence and catalog escaping."""
import csv
from contextlib import nullcontext
from html.parser import HTMLParser
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from report_module.catalog import csv_safe, render_index
from report_module.generators.report_manifest import manifest_csv_rows, write_manifest_csv
from report_module.normalize import normalize_manifest as nm
from report_module.presentation import enhance_report, scan_status_html


class MemoryPath:
    def __init__(self):
        self.stream = io.StringIO()
    def open(self, *args, **kwargs):
        return nullcontext(self.stream)


class ReadabilityContracts(unittest.TestCase):
    def test_navigation_has_unique_working_anchors_and_escaped_titles(self):
        text = '<html><head></head><body><h1>Report</h1><h2>1. A &amp; B</h2><p>x</p><h2>1. A &amp; B</h2></body></html>'
        result = enhance_report(text, family="image", output_path=Path("/tmp/report.html"))
        self.assertIn('id="section-1"', result)
        self.assertIn('id="section-2"', result)
        self.assertIn('href="#section-1"', result)
        self.assertIn('href="#section-2"', result)
        self.assertIn("1. A &amp; B</a>", result)
        self.assertLess(result.index('aria-label="Mục lục báo cáo"'), result.index('<h2'))
        self.assertIn("Chỉ mục các phiên image", result)

    def test_compact_status_preserves_coverage_without_hash_or_command(self):
        result = scan_status_html({"status": "success", "verification": "matched",
                                   "coverage": {"status": "inconclusive"},
                                   "command": ["sensitive-command"], "output_sha256": "full-hash"})
        self.assertIn("success", result)
        self.assertIn("inconclusive", result)
        self.assertNotIn("sensitive-command", result)
        self.assertNotIn("full-hash", result)

    def test_manifest_csv_preserves_all_raw_occurrences_and_omits_secret_values(self):
        config = {"trivy_result": {"SchemaVersion": 2, "Results": [{"Target": "pod.yaml",
                  "Misconfigurations": [{"ID": "CHECK", "Status": "FAIL", "Severity": "HIGH", "Message": "pod is privileged"},
                                        {"ID": "CHECK", "Status": "FAIL", "Severity": "HIGH", "Message": "pod is privileged"}]}]}}
        secret = {"trivy_result": {"SchemaVersion": 2, "Results": [{"Target": "pod.yaml", "Secrets": [
                  {"RuleID": "SECRET", "Severity": "CRITICAL", "Title": "Credential", "Match": "DO_NOT_EXPORT_SECRET",
                   "Code": {"Lines": [{"Content": "DO_NOT_EXPORT_CODE"}]}, "StartLine": 4, "EndLine": 4}]}]}}
        kubesec = {"results": [{"target_object": "pod.yaml", "status": "success", "scan": [
                   {"object": "Pod/pod", "score": -3, "scoring": {"critical": [{"id": "K", "reason": "=SUM(1,2)"}]}}]}]}
        sources = [{"path": "kubesec.json", "sha256": "k"}, {"path": "config.json", "sha256": "c"},
                   {"path": "secret.json", "sha256": "s"}]
        with patch.object(nm, "source_contexts", return_value={}):
            norm = nm.normalize(kubesec, config, secret, source_files=sources)
        inputs = norm["report_inputs"]
        rows = manifest_csv_rows(inputs["kubesec"], inputs["trivy"], inputs["secret"], normalized=norm)
        self.assertEqual(len(rows["trivy_config"]), 1)
        self.assertEqual(rows["trivy_config"][0]["occurrences"], 2)
        refs = json.loads(rows["trivy_config"][0]["raw_references"])
        self.assertEqual([ref["json_pointer"] for ref in refs],
                         ["/trivy_result/Results/0/Misconfigurations/0", "/trivy_result/Results/0/Misconfigurations/1"])
        self.assertEqual(rows["kubesec"][0]["kubesec_group"], "critical")
        self.assertNotIn("severity", rows["kubesec"][0])
        for values in rows.values():
            output = MemoryPath()
            write_manifest_csv(output, values)
            text = output.stream.getvalue()
            self.assertNotIn("DO_NOT_EXPORT_SECRET", text)
            self.assertNotIn("DO_NOT_EXPORT_CODE", text)
        output = MemoryPath()
        write_manifest_csv(output, rows["kubesec"])
        record = next(csv.DictReader(io.StringIO(output.stream.getvalue())))
        self.assertEqual(record["message"], "'=SUM(1,2)")
        self.assertEqual(record["kubesec_score"], "-3")

    def test_catalog_values_are_escaped_and_modes_distinguish_processing(self):
        row = {"family": "manifest", "session_id": "session", "started_at_local": "2026-11-13 +07:00",
               "target": "<script>alert(1)</script>", "scope": "single-manifest",
               "mode": "report", "status": "success",
               "coverage": "reported", "summary": "0 findings", "source_session_id": "original",
               "html": [], "pdf": [], "csv": [], "raw_dir": "/tmp/raw",
               "normalized_dir": "/tmp/normalized", "metadata": "/tmp/metadata.json"}
        text = render_index([row], Path("/tmp"), "Index")
        self.assertNotIn("<script>alert(1)</script>", text)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", text)
        self.assertIn("report · success", text)
        self.assertIn("Nguồn: original", text)
        self.assertEqual(csv_safe("=HYPERLINK()"), "'=HYPERLINK()")


if __name__ == "__main__":
    unittest.main()
