"""C04 regression checks: no scanners, network, temporary files or report output."""
import copy
import csv
from datetime import date
import io
import json
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from report_module.provenance import (
    object_array, raw_reference, raw_source, references_html, verified_run_id,
)
from report_module.normalize import normalize_image as ni, normalize_manifest as nm, normalize_k8s as nk
from report_module.generators import report_image as ri, report_manifest as rm, report_k8s as rk, report_kube_hunter as rh
from scanners import scan_image as si, scan_manifest as sm
from scanners.cluster import scan_trivy_k8s as sk
from report_module.common import validate_hunter_payload

ROOT = Path(__file__).resolve().parents[1]


def image_payload():
    return {
        "SchemaVersion": 2, "ArtifactType": "container_image", "ArtifactName": "example:old",
        "Metadata": {}, "Results": [{"Target": "Python", "Class": "lang-pkgs", "Type": "python-pkg",
            "Vulnerabilities": [
                {"VulnerabilityID": "CVE-2024-34069", "PkgName": "Werkzeug", "InstalledVersion": "3.0.1",
                 "FixedVersion": "3.0.3", "Severity": "HIGH", "SeveritySource": "ghsa", "PkgPath": "site/METADATA"},
                {"VulnerabilityID": "CVE-2024-34069", "PkgName": "Werkzeug", "InstalledVersion": "3.0.1",
                 "FixedVersion": "3.0.3", "Severity": "HIGH", "PkgPath": "other/METADATA"}]}]}


def manifest_payload():
    return {"trivy_result": {"SchemaVersion": 2, "Results": [{"Target": "sample.yaml",
        "Misconfigurations": [
            {"ID": "skip", "Status": "PASS"},
            {"ID": "CHECK", "Severity": "HIGH", "Message": "pod is privileged",
             "CauseMetadata": {"StartLine": 3, "EndLine": 4}},
            {"ID": "CHECK", "Severity": "HIGH", "Message": "pod is privileged",
             "CauseMetadata": {"StartLine": 3, "EndLine": 4}}]}]}}


def k8s_rules():
    return nk.load_rules(ROOT / "report_module/config/triage_rules.yaml")


def dereference(payload, pointer):
    value = payload
    for token in pointer.split("/")[1:]:
        token = token.replace("~1", "/").replace("~0", "~")
        value = value[int(token)] if isinstance(value, list) else value[token]
    return value


class MemoryFile(io.StringIO):
    def close(self):
        pass


class MemoryPath:
    def __init__(self):
        self.stream = MemoryFile()
    def open(self, *args, **kwargs):
        return self.stream


class EvidenceContracts(unittest.TestCase):
    def test_pointer_escaping(self):
        ref = raw_reference(None, "a/b", "~key", 0)
        self.assertEqual(ref["json_pointer"], "/a~1b/~0key/0")
        self.assertEqual(dereference({"a/b": {"~key": [42]}}, ref["json_pointer"]), 42)

    def test_run_id_needs_matched_success_metadata(self):
        for scan in ({}, {"run_id": "old"}, {"run_id": "old", "verification": "mismatch", "status": "success"},
                     {"run_id": "attempt", "verification": "matched", "status": "error"}):
            self.assertIsNone(verified_run_id(scan))
        self.assertEqual(verified_run_id({"run_id": "scan", "verification": "matched", "status": "success"}), "scan")

    def test_new_scan_records_environment_run_id(self):
        args = SimpleNamespace(severity=None, skip_db_update=False, timeout=900)
        with patch.dict(os.environ, {"THESIS_RUN_ID": "new-scan"}), patch.object(si, "configuration_snapshot", return_value={}):
            metadata = si.create_metadata("example:old", Path("example.json"), args)
        self.assertEqual(metadata["run_id"], "new-scan")

    def test_image_legacy_does_not_inherit_processing_run_id(self):
        with patch.dict(os.environ, {"THESIS_RUN_ID": "processing-only"}):
            normalized = ni.normalize(image_payload(), source={"file": "old.json", "sha256": "abc"})
        self.assertIsNone(normalized["run_id"])
        self.assertNotEqual(normalized["normalization"]["processing_run_id"], "processing-only")
        self.assertEqual(normalized["normalization"]["session_run_id"], "processing-only")
        refs = normalized["groups"][0]["cves"][0]["occurrences"]
        self.assertTrue(all(row["raw_ref"]["run_id"] is None for row in refs))

    def test_image_preserves_all_occurrences_before_deduplication(self):
        payload = image_payload()
        scan = {"run_id": "scan", "verification": "matched", "status": "success"}
        normalized = ni.normalize(payload, scan_metadata=scan, source={"file": "image.json", "sha256": "abc"})
        advisory = normalized["groups"][0]["cves"][0]
        self.assertEqual(normalized["run_id"], "scan")
        self.assertEqual(advisory["raw_record_count"], 2)
        for index, row in enumerate(advisory["occurrences"]):
            ref = row["raw_ref"]
            self.assertEqual(ref["run_id"], "scan")
            self.assertEqual(ref["json_pointer"], f"/Results/0/Vulnerabilities/{index}")
            self.assertEqual(dereference(payload, ref["json_pointer"])["PkgPath"], row["pkg_path"])

    def test_image_metadata_reader_preserves_run_id_only_as_evidence(self):
        raw = b'{"SchemaVersion":2}'
        metadata = {"schema": "image-scan-metadata/1", "run_id": "recorded", "status": "success",
                    "output_sha256": __import__("hashlib").sha256(raw).hexdigest()}
        with patch.object(Path, "is_file", return_value=True), patch.object(Path, "read_text", return_value=json.dumps(metadata)), patch.object(Path, "read_bytes", return_value=raw):
            scan = ni.read_scan_metadata(Path("image.json"))
        self.assertEqual(scan["run_id"], "recorded")
        self.assertEqual(scan["run_id_verification"], "verified")
        metadata["output_sha256"] = "mismatch"
        with patch.object(Path, "is_file", return_value=True), patch.object(Path, "read_text", return_value=json.dumps(metadata)), patch.object(Path, "read_bytes", return_value=raw):
            scan = ni.read_scan_metadata(Path("image.json"))
        self.assertIsNone(verified_run_id(scan))

    def test_image_wrapper_prefix_points_to_original_file(self):
        payload = image_payload()
        normalized = ni.normalize(payload, source={"prefix": ["trivy_result"]})
        ref = normalized["groups"][0]["cves"][0]["occurrences"][0]["raw_ref"]
        self.assertEqual(dereference({"trivy_result": payload}, ref["json_pointer"])["PkgName"], "Werkzeug")

    def test_image_csv_and_html_carry_raw_references(self):
        normalized = ni.normalize(image_payload(), source={"file": "raw.json", "sha256": "abc"})
        rows = ri.flat_rows(normalized["groups"])
        out = MemoryPath()
        ri.write_csv(out, rows)
        record = next(csv.DictReader(io.StringIO(out.stream.getvalue())))
        refs = json.loads(record["raw_references"])
        self.assertEqual(len(refs), 2)
        self.assertIsNone(refs[0]["run_id"])
        html, _ = ri.detail_table(rows, 3, 10, "example.csv")
        self.assertIn("/Results/0/Vulnerabilities/0", html)
        self.assertIn("/Results/0/Vulnerabilities/1", html)

    def test_manifest_keeps_original_indices_after_filtering_and_deduplication(self):
        payload = manifest_payload()
        original = copy.deepcopy(payload)
        with patch.object(nm, "source_contexts", return_value={}):
            normalized = nm.normalize({}, payload, {}, source_files=[
                {"path": "kubesec.json", "sha256": "k"}, {"path": "config.json", "sha256": "c"}])
        self.assertEqual(payload, original)
        row = normalized["misconfigs"][0]
        self.assertEqual(len(row["raw_refs"]), 2)
        self.assertEqual([r["json_pointer"] for r in row["raw_refs"]],
                         ["/trivy_result/Results/0/Misconfigurations/1", "/trivy_result/Results/0/Misconfigurations/2"])
        self.assertEqual(row["finding"]["_raw_refs"], row["raw_refs"])
        self.assertTrue(all(r["run_id"] is None for r in row["raw_refs"]))
        self.assertIn("/Misconfigurations/2", rm.trivy_details(normalized["report_inputs"]["trivy"]))

    def test_secret_references_do_not_copy_secret_values(self):
        secret = {"trivy_result": {"Results": [{"Target": "s.yaml", "Secrets": [
            {"RuleID": "RULE", "Severity": "HIGH", "StartLine": 2, "EndLine": 2,
             "Match": "DO_NOT_EXPORT_C04", "Code": {"Lines": [{"Content": "DO_NOT_EXPORT_C04"}]}}]}]}}
        with patch.object(nm, "source_contexts", return_value={}):
            normalized = nm.normalize({}, {}, secret)
        self.assertNotIn("DO_NOT_EXPORT_C04", json.dumps(normalized))
        self.assertEqual(normalized["secrets"][0]["raw_refs"][0]["json_pointer"], "/trivy_result/Results/0/Secrets/0")
        self.assertNotIn("DO_NOT_EXPORT_C04", rm.secret_details(normalized["report_inputs"]["secret"]))
        payload = image_payload()
        payload["Results"][0]["Secrets"] = secret["trivy_result"]["Results"][0]["Secrets"]
        normalized_image = ni.normalize(payload)
        self.assertNotIn("DO_NOT_EXPORT_C04", json.dumps(normalized_image))
        self.assertEqual(normalized_image["secrets"][0]["raw_refs"][0]["json_pointer"], "/Results/0/Secrets/0")

    def test_kubesec_pointer_escapes_scoring_group(self):
        payload = {"results": [{"scan": [{"scoring": {"a/b~": [{"id": "CHECK"}]}}]}]}
        with patch.object(nm, "source_contexts", return_value={}):
            normalized = nm.normalize(payload, {}, {})
        check = normalized["report_inputs"]["kubesec"]["results"][0]["scan"][0]["scoring"]["a/b~"][0]
        ref = check["_raw_refs"][0]
        self.assertEqual(dereference(payload, ref["json_pointer"])["id"], "CHECK")

    def test_k8s_references_preserve_resource_result_and_finding_indices(self):
        vuln = image_payload()["Results"][0]["Vulnerabilities"]
        payload = {"Resources": [{"Kind": "Pod", "Name": "app", "Namespace": "lab",
            "Results": [{"Target": "ignored", "Vulnerabilities": None},
                        {"Target": "Python", "Class": "lang-pkgs", "Type": "python-pkg", "Vulnerabilities": vuln,
                         "Misconfigurations": [{"ID": "SKIP", "Status": "PASS"}, {"ID": "CHECK", "Status": "FAIL"}],
                         "Secrets": [{"RuleID": "RULE", "Match": "DO_NOT_EXPORT_C04"}]}]}]}
        normalized = nk.normalize(payload, k8s_rules(), today=date(2026, 11, 12), raw_source_info={"file": "k8s.json", "sha256": "x"})
        row = normalized["vulnerabilities"][0]
        self.assertEqual(row["occurrences"], 2)
        self.assertEqual([r["json_pointer"] for r in row["raw_refs"]],
                         ["/Resources/0/Results/1/Vulnerabilities/0", "/Resources/0/Results/1/Vulnerabilities/1"])
        self.assertEqual(normalized["misconfigs"][0]["raw_refs"][0]["json_pointer"], "/Resources/0/Results/1/Misconfigurations/1")
        self.assertEqual(normalized["secrets"][0]["raw_refs"][0]["json_pointer"], "/Resources/0/Results/1/Secrets/0")
        self.assertNotIn("DO_NOT_EXPORT_C04", json.dumps(normalized))
        csv_rows = rk.collect_vulnerabilities(normalized)
        out = MemoryPath()
        rk.write_vuln_csv(out, csv_rows)
        refs = json.loads(next(csv.DictReader(io.StringIO(out.stream.getvalue())))["raw_references"])
        self.assertEqual(refs, row["raw_refs"])
        self.assertIn("/Vulnerabilities/1", rk.vuln_detail_table(csv_rows, 3, 10, "v.csv"))

    def test_hunter_vulnerability_and_service_have_separate_pointers(self):
        payload = {"nodes": [{"location": "192.0.2.1", "type": "Node"}],
                   "services": [{"location": "192.0.2.1:6443", "service": "API"}],
                   "vulnerabilities": [{"location": "192.0.2.1:6443", "vid": "KHV-TEST",
                                         "vulnerability": "Example finding", "severity": "HIGH"}]}
        path = ROOT / "results/cluster/raw/kube-hunter/kube-hunter-master.json"
        with patch.object(rh, "read_scan_metadata", return_value={"verification": "unavailable"}), patch.object(rh, "load_kube_hunter", return_value=payload), patch.object(Path, "is_file", return_value=False), patch.object(Path, "read_bytes", return_value=json.dumps(payload).encode()), patch.object(Path, "stat", return_value=SimpleNamespace(st_mtime=0)):
            target = rh.build_target(path)
        self.assertEqual(target["vulns"][0]["raw_refs"][0]["json_pointer"], "/vulnerabilities/0")
        self.assertEqual(target["services"][0]["_raw_refs"][0]["json_pointer"], "/services/0")
        self.assertIn("/services/0", rh.services_table(target))
        out = MemoryPath()
        rh.write_csv(out, target["vulns"])
        self.assertEqual(json.loads(next(csv.DictReader(io.StringIO(out.stream.getvalue())))["raw_references"])[0]["json_pointer"], "/vulnerabilities/0")

    def test_optional_trivy_null_collections_are_consistent(self):
        for value in (None, []):
            payload = image_payload()
            payload["Results"] = value
            self.assertIsNone(si.validate_payload(payload))
            self.assertEqual(ni.normalize(payload)["groups"], [])
            self.assertTrue(sm.trivy_result_is_valid({"SchemaVersion": 2, "Results": value}))
            with patch.object(nm, "source_contexts", return_value={}):
                self.assertEqual(nm.normalize({}, {"trivy_result": {"SchemaVersion": 2, "Results": value}}, {})["misconfigs"], [])
            self.assertEqual(sk.validate_payload({"Resources": [{"Results": value}]}), {"Resources": [{"Results": value}]})
            self.assertEqual(nk.normalize({"Resources": [{"Results": value}]}, k8s_rules())["vulnerabilities"], [])

    def test_malformed_collections_are_rejected_instead_of_becoming_empty(self):
        for value in ({}, "", 1, [None], ["finding"]):
            with self.subTest(value=value):
                payload = image_payload()
                payload["Results"] = value
                self.assertIsNotNone(si.validate_payload(payload))
                with self.assertRaises(ValueError):
                    ni.normalize(payload)
                self.assertFalse(sm.trivy_result_is_valid({"SchemaVersion": 2, "Results": value}))
                with self.assertRaises(ValueError):
                    nm.normalize({}, {"trivy_result": {"Results": value}}, {})
                with self.assertRaises(ValueError):
                    sk.validate_payload({"Resources": [{"Results": value}]})
                with self.assertRaises(ValueError):
                    rk._dict_items(value)

    def test_required_normalized_arrays_do_not_allow_null(self):
        with patch.object(Path, "is_file", return_value=True), patch.object(Path, "read_text", return_value=json.dumps(
                {"schema": ni.SCHEMA, "summary": {}, "image": {}, "groups": None})):
            with self.assertRaises(ValueError):
                ri.load_normalized(Path("normalized.json"))
        for value in (None, {}, ["bad"]):
            with patch.object(Path, "is_file", return_value=True), patch.object(Path, "read_text", return_value=json.dumps(
                    {"schema": 1, "misconfigs": value, "vulnerabilities": []})):
                with self.assertRaises(ValueError):
                    rk.load_trivy_k8s(Path("normalized.json"))
        data = {"schema": nm.SCHEMA, "run_id": "processing", "summary": {"raw_misconfig_fail": 0, "misconfig_after_dedupe": 0},
                "report_inputs": {"kubesec": {}, "trivy": {}, "secret": {}}, "misconfigs": None, "secrets": []}
        with patch.object(rm, "load_json", return_value=data):
            with self.assertRaises(ValueError):
                rm.load_normalized(Path("normalized.json"))
        with self.assertRaises(ValueError):
            validate_hunter_payload({"nodes": [], "services": [], "vulnerabilities": None})

    def test_malformed_json_is_rejected_by_all_report_loaders(self):
        for loader in (ri.load_normalized, rm.load_normalized, rk.load_trivy_k8s, rh.load_kube_hunter):
            with self.subTest(loader=loader.__module__), patch.object(Path, "is_file", return_value=True), patch.object(Path, "read_text", return_value="{"):
                with self.assertRaises(ValueError):
                    loader(Path("broken.json"))

    def test_reference_html_escapes_metadata_without_loading_payload(self):
        ref = {"file": "/tmp/<source>.json", "sha256": "abc", "json_pointer": "/Results/0",
               "run_id": None}
        rendered = references_html([ref])
        self.assertIn("&lt;source&gt;", rendered)
        self.assertIn("chưa có bằng chứng", rendered)


if __name__ == "__main__":
    unittest.main()
