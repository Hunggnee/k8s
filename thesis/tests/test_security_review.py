"""P0/P1 regression fixtures. No scanner, registry or cluster connection."""
import copy
import contextlib
from datetime import date
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch, Mock

from test_data_contracts import image_payload, manifest_payload, k8s_rules, MemoryPath
from report_module import contracts as dc, provenance as pv, common, history
from report_module.normalize import normalize_image as ni, normalize_manifest as nm, normalize_k8s as nk
from report_module.generators import report_image as ri, report_k8s as rk, report_manifest as rm, report_kube_hunter as rh
from report_module.privacy import sanitized, csv_safe
from report_module.experiments import compare_images, compare_k8s
from scanners import scan_image as si, scan_manifest as sm
from scanners.cluster import scan_kube_hunter as sh, scan_trivy_k8s as sk


def os_image():
    payload = image_payload()
    payload['Results'] = [{'Target': 'debian', 'Class': 'os-pkgs', 'Type': 'debian',
        'Packages': [{'ID': p, 'Name': p, 'SrcName': 'openssl', 'SrcVersion': '1.0', 'SrcRelease': '1'} for p in ('ssl', 'crypto')],
        'Vulnerabilities': [{'VulnerabilityID': 'CVE-2026-12345', 'PkgName': p, 'PkgID': p,
            'InstalledVersion': '1.0-1', 'FixedVersion': '1.0-2', 'Severity': 'HIGH', 'SeveritySource': 'debian'} for p in ('ssl', 'crypto')]}]
    return payload


def cluster(results=None, namespace='lab', name='app'):
    return {'ClusterName': 'lab', 'Resources': [{'Kind': 'Pod', 'Name': name, 'Namespace': namespace,
        'Results': copy.deepcopy(results if results is not None else image_payload()['Results'])}]}


class Workspace(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='review-unit-')
        self.root = Path(self.temp.name)
        self.addCleanup(self.temp.cleanup)

    def write(self, name, value):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value))
        return path


class ValidationAndDedupe(Workspace):
    def test_nullable_status_does_not_break_image_merge(self):
        data = image_payload()
        data['Results'][0]['Vulnerabilities'][0]['Status'] = None
        data['Results'][0]['Vulnerabilities'][1]['Status'] = 'affected'
        self.assertIsNone(si.validate_payload(data))
        norm = ni.normalize(data)
        self.assertEqual(norm['groups'][0]['cves'][0]['statuses'], ['', 'affected'])
        dc.validate_image_normalized(norm)

    def test_wrong_execution_metadata_types_rejected_before_reporting(self):
        for field, value in (('status', {}), ('exit_code', True), ('payload_valid', []), ('command', {})):
            raw = {'results': [{'scan': [{'scoring': {}}], field: value}]}
            with self.assertRaises(ValueError):
                nm.normalize(raw, {}, {})

    def test_missing_source_version_keeps_binary_occurrences_separate(self):
        data = os_image()
        for pkg in data['Results'][0]['Packages']:
            pkg.pop('SrcVersion')
        groups = ni.normalize(data)['groups']
        self.assertEqual(len(groups), 2)
        self.assertTrue(all(g['installed_source_version'] == '' and g['fix_requires_review'] for g in groups))

    def test_bad_lifecycle_config_rejected_before_assessment(self):
        config = ni.load_config()
        config['os_lifecycle']['debian']['12'].pop('security_end')
        with self.assertRaises(ValueError):
            ni.normalize(image_payload(), config=config)

    def test_zero_checks_nodeinfo_is_not_collector_coverage(self):
        data = {'Resources': [{'Kind': 'NodeInfo', 'Name': 'n', 'Results': [{'MisconfSummary': {'Successes': 0, 'Failures': 0}}]}]}
        self.assertEqual(sk.collector_nodes(data), [])
        self.assertEqual(nk.normalize(data, k8s_rules())['nodes'], [])

    def test_k8s_occurrence_array_and_missing_owner_rejected(self):
        normalized = nk.normalize(cluster(), k8s_rules())
        normalized['vulnerabilities'][0]['occurrences'] = [1]
        with self.assertRaises(ValueError):
            rk.load_trivy_k8s(self.write('bad-occurrence.json', normalized))
        data = cluster()
        data['Resources'][0].pop('Name')
        with self.assertRaises(ValueError):
            nk.normalize(data, k8s_rules())

    def test_image_two_true_duplicates_keep_two_occurrences(self):
        result = ni.normalize(image_payload())
        self.assertEqual(len(ri.flat_rows(result['groups'])), 1)
        self.assertEqual(result['groups'][0]['cves'][0]['raw_record_count'], 2)

    def test_image_same_advisory_different_source_package(self):
        data = os_image()
        data['Results'][0]['Packages'][1]['SrcName'] = 'other-source'
        self.assertEqual(len(ni.normalize(data)['groups']), 2)

    def test_image_same_advisory_different_source_version(self):
        data = os_image()
        data['Results'][0]['Packages'][1]['SrcVersion'] = '2.0'
        self.assertEqual(len(ni.normalize(data)['groups']), 2)

    def test_image_missing_srcname_uses_binary_identity(self):
        data = os_image()
        for pkg in data['Results'][0]['Packages']:
            pkg.pop('SrcName')
        groups = ni.normalize(data)['groups']
        self.assertEqual({g['source_package'] for g in groups}, {'ssl', 'crypto'})

    def test_image_unknown_versions_are_not_assumed_equal(self):
        data = image_payload()
        for item in data['Results'][0]['Vulnerabilities']:
            item.pop('InstalledVersion')
        self.assertEqual(len(ri.flat_rows(ni.normalize(data)['groups'])), 2)

    def test_image_multiple_fixed_versions_and_severity_sources_preserved(self):
        data = os_image()
        row = data['Results'][0]['Vulnerabilities'][1]
        row.update(FixedVersion='1.0-3, 2.0-1', Severity='CRITICAL', SeveritySource='nvd')
        unit = ni.normalize(data)['groups'][0]['cves'][0]
        self.assertEqual(unit['fixed_versions'], ['1.0-2', '1.0-3, 2.0-1'])
        self.assertEqual(unit['severity_sources'], ['debian', 'nvd'])
        self.assertEqual(unit['severity_source'], 'nvd')
        self.assertEqual(len(unit['occurrences']), 2)
        self.assertTrue(unit['fix_requires_review'])

    def test_cvss_vendor_null_is_accepted_without_crash(self):
        data = image_payload()
        data['Results'][0]['Vulnerabilities'][0]['CVSS'] = {'ghsa': None, 'nvd': {'V3Score': 7.5}}
        self.assertIsNone(si.validate_payload(data))
        normalized = ni.normalize(data)
        self.assertEqual(normalized['groups'][0]['cves'][0]['cvss3'], 7.5)

    def test_malformed_nested_raw_fields_rejected_by_scanner_and_normalizer(self):
        for field, value in (('CVSS', []), ('CVSS', {'ghsa': 'bad'}), ('CVSS', {'ghsa': {'V3Score': True}}),
                             ('VendorSeverity', {'nvd': None}), ('PkgName', {}), ('FixedVersion', [])):
            with self.subTest(field=field):
                data = image_payload()
                data['Results'][0]['Vulnerabilities'][0][field] = value
                self.assertIsNotNone(si.validate_payload(data))
                with self.assertRaises(ValueError):
                    ni.normalize(data)

    def test_malformed_image_metadata_rejected(self):
        for md in ({'ImageConfig': []}, {'OS': []}, {'RepoDigests': [None]}, {'ImageConfig': {'config': {'Env': {}}}}):
            data = image_payload()
            data['Metadata'] = md
            self.assertIsNotNone(si.validate_payload(data))

    def test_k8s_boolean_schema_is_rejected(self):
        result = nk.normalize(cluster(), k8s_rules())
        result['schema'] = True
        with self.assertRaises(ValueError):
            rk.load_trivy_k8s(self.write('invalid.json', result))

    def test_reporters_reject_missing_finding_fields_and_false_totals(self):
        image = ni.normalize(image_payload())
        image['groups'][0]['cves'][0].pop('severity')
        with self.assertRaises(ValueError):
            ri.load_normalized(self.write('image.json', image))
        k8s = nk.normalize(cluster(), k8s_rules())
        k8s['vulnerabilities'] = [{}]
        with self.assertRaises(ValueError):
            rk.load_trivy_k8s(self.write('cluster.json', k8s))
        manifest = nm.normalize({}, manifest_payload(), {})
        manifest['report_inputs']['trivy']['trivy_result']['Results'][0]['Misconfigurations'] = []
        with self.assertRaises(ValueError):
            rm.load_normalized(self.write('manifest.json', manifest))

    def test_optional_trivy_arrays_null_but_required_hunter_arrays_not_null(self):
        data = image_payload()
        for field in ('Packages', 'Vulnerabilities', 'Secrets', 'Misconfigurations'):
            data['Results'][0][field] = None
        self.assertEqual(ni.normalize(data)['groups'], [])
        for field in ('nodes', 'services', 'vulnerabilities'):
            hunter = {'nodes': [], 'services': [], 'vulnerabilities': []}
            hunter[field] = None
            with self.assertRaises(ValueError):
                common.validate_hunter_payload(hunter)

    def test_manifest_same_rule_different_container_and_resource(self):
        data = manifest_payload()
        rows = data['trivy_result']['Results'][0]['Misconfigurations'] = [
            {'ID': 'CHECK', 'Severity': 'HIGH', 'Message': "container 'a' is privileged", 'CauseMetadata': {'Resource': 'Pod/lab/app'}},
            {'ID': 'CHECK', 'Severity': 'HIGH', 'Message': "container 'b' is privileged", 'CauseMetadata': {'Resource': 'Pod/lab/app'}},
            {'ID': 'CHECK', 'Severity': 'HIGH', 'Message': "container 'a' is privileged", 'CauseMetadata': {'Resource': 'Pod/lab/other'}}]
        result = nm.normalize({}, data, {})
        self.assertEqual(len(result['misconfigs']), 3)
        self.assertEqual(result['summary']['raw_misconfig_fail'], len(rows))

    def test_k8s_same_owner_advisory_independent_targets(self):
        result = image_payload()['Results'][0]
        data = cluster([dict(result, Target='container-a/Python'), dict(result, Target='container-b/Python')])
        rows = nk.normalize(data, k8s_rules())['vulnerabilities']
        self.assertEqual(len(rows), 2)
        self.assertEqual(sum(r['occurrences'] for r in rows), 4)

    def test_k8s_same_target_different_containers_and_ecosystems(self):
        result = image_payload()['Results'][0]
        data = cluster([dict(result, ContainerName='a'), dict(result, ContainerName='b'),
                        dict(result, ContainerName='b', Type='gobinary')])
        rows = nk.normalize(data, k8s_rules())['vulnerabilities']
        self.assertEqual(len(rows), 3)
        self.assertEqual({r['container'] for r in rows}, {'a', 'b'})

    def test_k8s_misconfig_same_rule_different_resource_container_and_scope(self):
        data = cluster([{'Target': 'pod', 'Misconfigurations': [
            {'ID': 'CHECK', 'Message': m, 'Severity': 'HIGH'} for m in ("pod is privileged", "container 'a' is privileged", "container 'b' is privileged")]}])
        data['Resources'].append(dict(copy.deepcopy(data['Resources'][0]), Name='other'))
        self.assertEqual(len(nk.normalize(data, k8s_rules())['misconfigs']), 6)

    def test_unique_advisory_severity_uses_worst_once(self):
        self.assertEqual(rk.unique_severity_counts([{'cve': 'ID', 'severity': s} for s in ('LOW', 'CRITICAL')]), {'CRITICAL': 1})


class EvidenceAndPrivacy(Workspace):
    def test_empty_normalized_cannot_hide_nonempty_raw(self):
        path = self.write('raw.json', image_payload())
        data = ni.normalize(image_payload(), source=pv.raw_source(path))
        data['groups'] = []
        for key in ('runtime_scope', 'kernel_headers_scope', 'after_dedupe_by_source'):
            data['summary'][key]['findings_or_units'] = 0
            data['summary'][key]['critical_high'] = 0
            data['summary'][key]['severity'] = {s: 0 for s in ni.SEV_ORDER}
        with self.assertRaises(ValueError):
            ri.load_normalized(self.write('hidden.json', data))

    def test_reference_with_wrong_recorded_scan_id_rejected(self):
        path = self.write('raw.json', image_payload())
        self.write('raw.meta.json', {'status': 'success', 'run_id': 'scan-a', 'output_sha256': common.sha256(path)})
        ref = pv.raw_reference(pv.raw_source(path), 'Results', 0, 'Vulnerabilities', 0)
        ref['run_id'] = 'scan-b'
        with self.assertRaises(ValueError):
            pv.verify_references({'raw_refs': [ref]})

    def test_malformed_reference_and_valid_pointer_to_wrong_target_rejected(self):
        with self.assertRaises(ValueError):
            pv.verify_references({'raw_refs': [{}]})
        payload = image_payload()
        payload['Results'].append(dict(copy.deepcopy(payload['Results'][0]), Target='other'))
        path = self.write('raw.json', payload)
        ref = pv.raw_reference(pv.raw_source(path), 'Results', 1, 'Vulnerabilities', 0)
        with self.assertRaises(ValueError):
            pv.verify_references({'target': 'Python', 'cve': 'CVE-2024-34069', 'raw_refs': [ref]})

    def test_raw_reference_hash_pointer_and_identity_mismatch_detected(self):
        path = self.write('raw.json', image_payload())
        ref = pv.raw_reference(pv.raw_source(path), 'Results', 0, 'Vulnerabilities', 0)
        finding = {'cve': 'CVE-2024-34069', 'raw_refs': [ref]}
        self.assertEqual(pv.verify_references(finding)['status'], 'verified')
        for mutate in ('hash', 'pointer', 'identity'):
            row = copy.deepcopy(finding)
            if mutate == 'hash': row['raw_refs'][0]['sha256'] = '0' * 64
            elif mutate == 'pointer': row['raw_refs'][0]['json_pointer'] = '/Results/0/Vulnerabilities/99'
            else: row['cve'] = 'CVE-2026-99999'
            with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                pv.verify_references(row)

    def test_report_boundary_rechecks_raw_after_normalization(self):
        path = self.write('raw.json', image_payload())
        normalized = ni.normalize(image_payload(), source=pv.raw_source(path))
        norm_path = self.write('norm.json', normalized)
        self.assertEqual(ri.load_normalized(norm_path)['evidence_verification']['status'], 'verified')
        path.write_text('{}')
        with self.assertRaises(ValueError):
            ri.load_normalized(norm_path)

    def test_historical_missing_raw_and_scan_id_remain_unverified(self):
        result = ni.normalize(image_payload(), source={'file': str(self.root / 'missing.json'), 'sha256': 'a' * 64})
        loaded = ri.load_normalized(self.write('history.json', result))
        self.assertIsNone(loaded['run_id'])
        self.assertEqual(loaded['evidence_verification']['status'], 'unverified')

    def test_processing_id_different_from_scan_and_each_other(self):
        scan = {'status': 'success', 'verification': 'matched', 'run_id': 'scan-1'}
        a, b = (ni.normalize(image_payload(), scan_metadata=scan) for _ in range(2))
        ids = {a['normalization']['processing_run_id'], b['normalization']['processing_run_id'], scan['run_id']}
        self.assertEqual(len(ids), 3)
        self.assertEqual(a['run_id'], scan['run_id'])

    def test_detected_secret_redacts_free_text_in_normalized_html_and_csv(self):
        marker = 'SYNTHETIC_PRIVATE_MATERIAL_91'
        data = image_payload()
        data['Results'][0]['Secrets'] = [{'RuleID': 'RULE', 'Match': marker, 'Title': 'Credential ' + marker}]
        data['Results'][0]['Vulnerabilities'][0]['Title'] = 'text ' + marker
        result = ni.normalize(data)
        rows = ri.flat_rows(result['groups'])
        out = MemoryPath()
        ri.write_csv(out, rows)
        html = ri.build_html(result, rows, source_name='raw.json', csv_name='all.csv', detail_severity='HIGH', max_findings=1, top_packages=1)
        for output in (json.dumps(result), out.stream.getvalue(), html):
            self.assertTrue(marker not in output, 'Detected secret escaped redaction (content suppressed)')

    def test_manifest_secret_title_and_cross_tool_message_redacted(self):
        marker = 'SYNTHETIC_PRIVATE_MATERIAL_92'
        secret = {'trivy_result': {'Results': [{'Target': 'pod', 'Secrets': [{'RuleID': 'R', 'Match': marker, 'Title': marker}]}]}}
        config = manifest_payload()
        config['trivy_result']['Results'][0]['Misconfigurations'][1]['Message'] = marker
        result = nm.normalize({}, config, secret)
        html = rm.build_html(**{'kubesec': result['report_inputs']['kubesec'], 'trivy': result['report_inputs']['trivy'], 'secret': result['report_inputs']['secret']})
        self.assertTrue(marker not in json.dumps(result) and marker not in html, 'Secret redaction failure (content suppressed)')

    def test_csv_formula_prefixes_after_whitespace_and_controls(self):
        for value in ('=SUM(1)', ' +SUM(1)', '\t=SUM(1)', '\r@command', '\n-HYPERLINK()', '\ufeff=SUM(1)'):
            self.assertTrue(str(csv_safe(value)).startswith("'"))
        self.assertEqual(csv_safe(-3), -3)

    def test_hunter_observed_service_without_vulnerability_is_preserved(self):
        path = self.write('hunter.json', {'nodes': [], 'services': [{'service': 'API', 'location': '192.0.2.1:6443'}], 'vulnerabilities': []})
        target = rh.build_target(path)
        self.assertEqual(len(target['services']), 1)
        self.assertEqual(target['vulns'], [])
        self.assertIn('192.0.2.1:6443', rh.build_html([target], source_names=[path.name], csv_name=None))

    def test_hunter_explicit_missing_path_does_not_fall_back(self):
        self.write('available/same.json', {})
        requested = self.root / 'absent/same.json'
        self.assertEqual(rh.resolve_json_arg(requested, self.root / 'available'), requested)

    def test_pdf_failure_keeps_old_bytes_and_separate_render_id(self):
        path = self.root / 'old.pdf'
        old = b'%PDF-1.4\nold valid\n%%EOF\n'
        path.write_bytes(old)
        with patch.object(common.shutil, 'which', return_value='/mock/weasyprint'), contextlib.redirect_stdout(io.StringIO()):
            ok = common.render_pdf_atomic('<html>test</html>', path, runner=lambda *a, **k: SimpleNamespace(returncode=8, stderr='renderer failure'))
        self.assertFalse(ok)
        self.assertEqual(path.read_bytes(), old)
        meta = json.loads(path.with_suffix('.pdf.meta.json').read_text())
        self.assertTrue(meta['previous_pdf_retained'])
        self.assertEqual(meta['retained_pdf_sha256'], hashlib.sha256(old).hexdigest())
        self.assertEqual(meta['pdf_render_id'], meta['run_id'])


class ExecutionAndRules(Workspace):
    def test_zero_exit_with_failure_diagnostics_is_partial(self):
        for text in ('WARN unable to scan image', 'ERROR permission denied', 'FATAL collector failed'):
            self.assertTrue(common.diagnostics_incomplete(text))
        self.assertFalse(common.diagnostics_incomplete('INFO scan complete\nWARN secret scanning is enabled'))
        record = {'exit_code': 0, 'stderr': 'WARN unable to inspect a target',
                  'trivy_result': {'SchemaVersion': 2, 'Results': []}}
        self.assertFalse(sm.classify(record, 'trivy'))
        self.assertEqual(record['execution_status'], 'partial')
        self.assertEqual(rm.trivy_execution_state(record), 'PARTIAL')

    def test_complete_nodes_do_not_hide_trivy_soft_failure(self):
        data = {'ClusterName': 'lab', 'Resources': [{'Kind': 'NodeInfo', 'Name': 'n', 'Results': [
            {'Target': 'n', 'MisconfSummary': {'Successes': 1, 'Failures': 0}}]}]}
        def process(command, **kwargs):
            Path(command[command.index('--output') + 1]).write_text(json.dumps(data))
            return SimpleNamespace(returncode=0, communicate=lambda **kw: ('', 'WARN unable to scan workload image'))
        args = SimpleNamespace(result_dir=None, output=None, timeout=1, context=None)
        with patch.object(sk, 'parse_args', return_value=args), patch.object(sk, 'result_path', return_value=self.root), patch.object(sk.shutil, 'which', return_value='/mock'), patch.object(sk, 'current_context', return_value=('lab', '')), patch.object(sk, 'version_snapshot', return_value={}), patch.object(sk.subprocess, 'run', return_value=SimpleNamespace(returncode=0, stdout='{"items":[{"metadata":{"name":"n"}}]}', stderr='')), patch.object(sk.subprocess, 'Popen', side_effect=process), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(sk.main.__wrapped__(), 3)
        meta = json.loads((self.root / 'trivy-k8s.meta.json').read_text())
        self.assertEqual(meta['coverage']['node_status'], 'complete')
        self.assertEqual(meta['coverage']['status'], 'partial')

    def test_hunter_valid_observations_with_soft_failure_return_partial(self):
        payload = {'nodes': [], 'services': [{'location': '192.0.2.1:6443', 'service': 'API'}], 'vulnerabilities': []}
        args = SimpleNamespace(ip='192.0.2.1', output=None, result_dir=None, timeout=1)
        with patch.object(sh, 'parse_args', return_value=args), patch.object(sh, 'result_path', return_value=self.root), patch.object(sh, 'hunter_version', return_value={}), patch.object(sh.subprocess, 'run', return_value=SimpleNamespace(returncode=0, stdout=json.dumps(payload), stderr='WARN failed to inspect one endpoint')), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(sh.main.__wrapped__(), 3)
        self.assertEqual(json.loads((self.root / 'kube-hunter-192.0.2.1.meta.json').read_text())['coverage']['status'], 'partial')

    def test_manifest_only_partial_valid_tool_is_not_total_failure_or_clean(self):
        manifest = self.root / 'input.yaml'
        manifest.write_text('apiVersion: v1\nkind: Pod\nmetadata: {name: test}\n')
        def partial(target, output, **kwargs):
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(json.dumps({'status': 'partial', 'execution_status': 'partial'}))
            return False
        args = SimpleNamespace(kubesec_only=False, trivy_only=True, result_dir=None, manifest=manifest,
                               manifest_dir=self.root, no_secret=True, timeout=1)
        with patch.object(sm, 'parse_args', return_value=args), patch.object(sm, 'result_path', return_value=self.root / 'raw'), patch.object(sm, 'record_inputs'), patch.object(sm, 'scan_with_trivy', side_effect=partial), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(sm.main.__wrapped__(), 3)

    def test_kubesec_null_scoring_group_and_boolean_score_rejected(self):
        for score, scoring in ((True, {}), (0, {'critical': None})):
            raw = [{'valid': True, 'object': 'Pod/app', 'score': score, 'scoring': scoring}]
            self.assertFalse(sm.kubesec_scan_is_valid(raw))
            with self.assertRaises(ValueError):
                nm.normalize({'results': [{'scan': raw}]}, {}, {})

    def test_kubesec_exit_two_is_finding_not_execution_error(self):
        record = {'exit_code': 2, 'scan': [{'valid': True, 'object': 'Pod/app', 'scoring': {'critical': [{'id': 'CHECK'}]}}]}
        self.assertTrue(sm.classify(record, 'kubesec'))
        self.assertEqual(record['status'], 'success_with_findings')

    def test_invalid_manifest_kubesec_exit_two_is_error(self):
        record = {'exit_code': 2, 'scan': [{'valid': False, 'object': 'Pod/app', 'scoring': {}}]}
        self.assertFalse(sm.classify(record, 'kubesec'))

    def test_hunter_timeout_preserves_old_raw_but_marks_new_attempt_failed(self):
        path = self.write('hunter.json', {'nodes': [], 'services': [], 'vulnerabilities': []})
        old = path.read_bytes()
        with patch.object(sh, 'hunter_version', return_value={}), patch.object(sh.subprocess, 'run', side_effect=subprocess.TimeoutExpired(['mock'], 1)), contextlib.redirect_stdout(io.StringIO()):
            ok, _ = sh.scan_target('mock', '192.0.2.1', path, 1)
        self.assertFalse(ok)
        self.assertEqual(path.read_bytes(), old)
        self.assertEqual(json.loads(path.with_suffix('.meta.json').read_text())['error_type'], 'timeout')
        self.assertTrue(rh.build_target(path)['missing'])

    def test_k8s_timeout_records_failure_and_signals_collector_process(self):
        args = SimpleNamespace(result_dir=None, output=None, timeout=1, context=None)
        process = Mock(returncode=130)
        process.communicate.side_effect = [subprocess.TimeoutExpired(['mock'], 1), ('', 'timeout')]
        with patch.object(sk, 'parse_args', return_value=args), patch.object(sk, 'result_path', return_value=self.root), patch.object(sk.shutil, 'which', return_value='/mock'), patch.object(sk, 'current_context', return_value=('lab', '')), patch.object(sk, 'version_snapshot', return_value={}), patch.object(sk.subprocess, 'run', return_value=SimpleNamespace(returncode=0, stdout='{"items":[]}', stderr='')), patch.object(sk.subprocess, 'Popen', return_value=process), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = sk.main.__wrapped__()
        self.assertEqual(code, 1)
        process.send_signal.assert_called_once()
        self.assertEqual(json.loads((self.root / 'trivy-k8s.meta.json').read_text())['error_type'], 'timeout')

    def test_nodeinfo_missing_or_malformed_is_not_complete(self):
        data = {'Resources': [{'Kind': 'Node', 'Name': 'node-a', 'Results': []}]}
        result = nk.normalize(data, k8s_rules())
        self.assertEqual(result['summary']['node_coverage']['missing'], ['node-a'])
        self.assertEqual(result['summary']['node_coverage']['status'], 'partial')
        for value in (True, -1, '1'):
            broken = {'Resources': [{'Kind': 'NodeInfo', 'Name': 'n', 'Results': [{'MisconfSummary': {'Successes': value}}]}]}
            with self.assertRaises(ValueError):
                nk.normalize(broken, k8s_rules())

    def test_expired_rule_falls_through_to_defaults(self):
        data = {'Resources': [{'Kind': 'NodeInfo', 'Name': 'n', 'Results': [{'Misconfigurations': [{'ID': 'KCV-0059', 'Severity': 'HIGH'}]}]}]}
        result = nk.normalize(data, k8s_rules(), today=date(2028, 1, 1))
        self.assertEqual(result['misconfigs'][0]['disposition'], 'ACTIONABLE')
        self.assertTrue(any('hết hạn' in w for w in result['warnings']))

    def test_multiple_matching_rules_keep_first_and_all_match_ids(self):
        result = nk.normalize(cluster([{'Misconfigurations': [{'ID': 'KCV-0001', 'Severity': 'CRITICAL'}]}], namespace='kube-system', name='kube-apiserver-master'), k8s_rules())
        row = result['misconfigs'][0]
        self.assertEqual(row['disposition'], 'REVIEW')
        self.assertEqual(row['rule'], 'apiserver-anonymous-auth')
        self.assertEqual(row['matched_rules'], ['apiserver-anonymous-auth', 'kubeadm-static-pods'])

    def test_assumption_label_does_not_claim_verified_or_reduce_severity(self):
        result = nk.normalize(cluster([{'Misconfigurations': [{'ID': 'KSV-0125', 'Severity': 'CRITICAL'}]}], namespace='kube-system'), k8s_rules())
        row = result['misconfigs'][0]
        self.assertEqual(row['severity'], 'CRITICAL')
        self.assertEqual(row['classification_status'], 'needs_verification')

    def test_vulnerability_defaults_and_root_priority(self):
        for namespace, fixed, expected in (('lab', '', 'NO_FIX'), ('lab', '3.0.3', 'ACTIONABLE'), ('kube-system', '3.0.3', 'UPGRADE')):
            data = cluster(namespace=namespace)
            for v in data['Resources'][0]['Results'][0]['Vulnerabilities']:
                v['FixedVersion'] = fixed
            result = nk.normalize(data, k8s_rules())
            self.assertEqual(result['vulnerabilities'][0]['disposition'], expected)
        rows = [dict(result['vulnerabilities'][0], disposition=d) for d in nk.DISPOSITIONS]
        self.assertEqual(nk.build_root_causes(rows)[0]['disposition'], 'ACTIONABLE')

    def test_partial_status_cannot_be_successful_report(self):
        for scan in ({'status': 'error'}, {'status': 'unknown', 'attempt_status': 'error'}, {'coverage': {'status': 'partial'}}, {'coverage': {'status': 'inconclusive'}}):
            self.assertEqual(common.report_exit_code(scan), 3)

    def test_bad_rules_settings_and_boolean_version_rejected(self):
        for values in ({'version': True}, {'version': 1, 'settings': []}, {'version': 1, 'settings': {'system_namespaces': 'kube-system'}}, {'version': 1, 'defaults': {'misconfig': []}}):
            with self.assertRaises(nk.RulesError):
                nk.load_rules(self.write('rules.yaml', values))


class HistoryAndComparison(Workspace):
    def controlled_image_pair(self, *, change_database=False, keep_old_version=False):
        data = image_payload()
        data['Metadata'] = {'RepoDigests': ['example@sha256:' + '1' * 64]}
        data['Results'][0]['Packages'] = [{'Name': 'Werkzeug', 'Version': '3.0.1'}]
        after = copy.deepcopy(data)
        after['Metadata']['RepoDigests'] = ['example@sha256:' + '2' * 64]
        after['Results'][0]['Packages'][0]['Version'] = '3.0.1' if keep_old_version else '3.0.3'
        after['Results'][0]['Vulnerabilities'] = []
        paths = [self.write('before.json', data), self.write('after.json', after)]
        for i, path in enumerate(paths):
            db = {'Version': 2, 'UpdatedAt': '2026-11-02' if i == 1 and change_database else '2026-11-01'}
            self.write(path.stem + '.meta.json', {'run_id': path.stem, 'status': 'success', 'output_path': str(path),
                'output_sha256': common.sha256(path), 'scanner_exit_code': 0, 'payload_valid': True, 'raw_output_updated': True,
                'configuration': {}, 'requested_options': {'list_all_packages': True},
                'command': ['trivy', 'image', '--scanners', 'vuln,secret', '--output', 'temporary.json', path.stem],
                'tool_before': {'data': {'Version': '0.75.0', 'VulnerabilityDB': db}},
                'tool_after': {'data': {'Version': '0.75.0', 'VulnerabilityDB': db}}})
        return paths

    def test_controlled_rescan_requires_real_package_change(self):
        result = compare_images(*self.controlled_image_pair())
        self.assertEqual(result['no_longer_reported'][0]['assessment'], 'supported_by_rescan_and_package_change')

    def test_changed_database_cannot_confirm_remediation(self):
        result = compare_images(*self.controlled_image_pair(change_database=True))
        self.assertEqual(result['status'], 'requires_review')
        self.assertEqual(result['no_longer_reported'][0]['assessment'], 'insufficient_evidence_of_remediation')

    def test_advisory_disappears_but_version_unchanged_requires_review(self):
        result = compare_images(*self.controlled_image_pair(keep_old_version=True))
        self.assertEqual(result['no_longer_reported'][0]['assessment'], 'insufficient_evidence_of_remediation')

    def test_runtime_probe_detects_duplicate_distribution_and_wrong_import_path(self):
        from tools import inspect_python_runtime as runtime
        def dist(version, folder):
            return SimpleNamespace(metadata={'Name': 'demo'}, version=version, _path=Path(folder) / 'demo.dist-info',
                                   files=[Path('demo/__init__.py')], locate_file=lambda path: Path(folder) / path)
        distributions = [dist('1', '/site-one'), dist('2', '/site-two')]
        with patch.object(runtime.metadata, 'distributions', return_value=distributions), patch.object(runtime.importlib, 'import_module', return_value=SimpleNamespace(__file__='/unexpected/demo/__init__.py', __version__='1')):
            result = runtime.inspect_module('demo')
        self.assertTrue(result['multiple_installs'] and result['needs_review'])
        self.assertEqual(result['import_file_owners'], [])

    def test_runtime_probe_matches_actual_file_to_distribution(self):
        from tools import inspect_python_runtime as runtime
        dist = SimpleNamespace(metadata={'Name': 'demo'}, version='2', _path=Path('/site/demo.dist-info'),
                               files=[Path('demo/__init__.py')], locate_file=lambda path: Path('/site') / path)
        with patch.object(runtime.metadata, 'distributions', return_value=[dist]), patch.object(runtime.importlib, 'import_module', return_value=SimpleNamespace(__file__='/site/demo/__init__.py', __version__='2')):
            result = runtime.inspect_module('demo')
        self.assertFalse(result['needs_review'])

    def test_snapshot_offline_refuses_overwrite_and_keeps_input_hash(self):
        from tools import experiment
        path = self.write('raw-input.json', image_payload())
        original = common.sha256(path)
        output = self.root / 'snapshot.json'
        args = ['snapshot', '--offline', '--scope', 'fixture', '--raw', str(path), '--output', str(output)]
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(experiment.main(args), 0)
            saved = output.read_bytes()
            self.assertEqual(experiment.main(args), 1)
        self.assertEqual(output.read_bytes(), saved)
        self.assertEqual(common.sha256(path), original)

    def test_duplicate_session_id_refuses_overwrite(self):
        from report_module import sessions
        fixed = SimpleNamespace(strftime=lambda value: '20261114-000000-000000Z-')
        with patch.dict(os.environ, {}, clear=True), patch.object(sessions, 'RESULTS_DIR', self.root / 'results'), patch.object(sessions, 'REPORTS_DIR', self.root / 'reports'), patch.object(sessions, 'datetime') as clock, patch.object(sessions.uuid, 'uuid4', return_value=SimpleNamespace(hex='a' * 32)):
            clock.now.return_value = fixed
            first = sessions.Session('image')
            marker = first.results / 'session.meta.json'
            saved = marker.read_bytes()
            with self.assertRaises(FileExistsError):
                sessions.Session('image')
            self.assertEqual(marker.read_bytes(), saved)

    def test_manifest_experiment_fixtures_have_independent_expectations(self):
        import yaml
        root = Path(__file__).resolve().parents[1] / 'fixtures/security_review'
        expectations = json.loads((root / 'expected.json').read_text())
        self.assertEqual(len(expectations['cases']), 6)
        for case in expectations['cases']:
            doc = yaml.safe_load((root / case['file']).read_text())
            flags = case['expected_configuration_facts']
            container = doc['spec']['containers'][0]
            if 'declared_privileged' in flags:
                self.assertIs(container['securityContext']['privileged'], True)
            if 'no_declared_seccomp' in flags:
                self.assertNotIn('seccompProfile', doc['spec']['securityContext'])
                self.assertNotIn('seccompProfile', container['securityContext'])
            if 'sidecar_declared_unconfined' in flags:
                self.assertEqual(doc['spec']['containers'][1]['securityContext']['seccompProfile']['type'], 'Unconfined')

    def managed(self, day, status='success'):
        sid = f'202611{day:02d}-000000-000000Z-aaaaaaaa'
        path = self.root / 'history' / sid
        path.mkdir(parents=True)
        self.write('history/' + sid + '/session.meta.json', {'schema': 'output-session/2', 'kind': 'health-check',
            'session_id': sid, 'status': status, 'finished_at': None if status == 'running' else 'time',
            'output_roots': [{'area': 'history', 'path': str(path)}]})
        return path

    def test_retention_keeps_running_unmanaged_symlink_and_external_data(self):
        old, new, running = self.managed(1), self.managed(2), self.managed(3, 'running')
        unmanaged = self.root / 'history/20261104-000000-000000Z-aaaaaaaa'
        unmanaged.mkdir()
        outside = self.write('outside/data.json', {'preserved': True})
        (self.root / 'history/20261105-000000-000000Z-aaaaaaaa').symlink_to(outside.parent, target_is_directory=True)
        self.assertEqual(history.retain(self.root / 'history', 1), [old])
        self.assertFalse(old.exists())
        self.assertTrue(new.exists() and running.exists() and unmanaged.exists() and outside.exists())

    def test_retention_zero_and_invalid_keep(self):
        self.managed(1)
        self.assertEqual(history.retain(self.root / 'history', 0), [])
        for value in (-1, True):
            with self.assertRaises(ValueError):
                history.retention_candidates(self.root / 'history', value)

    def test_disappeared_advisory_without_comparable_db_is_not_remediation(self):
        before = self.write('before.json', image_payload())
        after_data = image_payload()
        after_data['Results'][0]['Vulnerabilities'] = []
        after = self.write('after.json', after_data)
        result = compare_images(before, after)
        self.assertEqual(result['status'], 'requires_review')
        self.assertEqual(result['no_longer_reported'][0]['assessment'], 'package_not_reported_requires_runtime_verification')

    def test_k8s_comparison_keeps_still_reported_versions_and_limitations(self):
        a = nk.normalize(cluster(), k8s_rules())
        b = copy.deepcopy(a)
        b['vulnerabilities'][0]['installed'] = '4.0.0'
        result = compare_k8s(a, b)
        self.assertEqual(len(result['still_reported']), 1)
        self.assertTrue(result['comparison_limitations'])


if __name__ == '__main__':
    unittest.main()
