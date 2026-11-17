"""R01/R02 regressions: local raw/sidecar fixtures, no scanner or cluster."""
import copy
import csv
import json
from pathlib import Path
import tempfile
import unittest

from report_module import catalog, common, contracts, provenance
from report_module.generators import report_kube_hunter as hunter, report_manifest as manifest
from report_module.normalize import normalize_manifest, normalize_k8s
from test_data_contracts import k8s_rules


class LocalEvidence(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='r01-r02-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def write(self, name, data):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data), encoding='utf-8')
        return path


class HunterAggregateStatus(LocalEvidence):
    def target(self, name, coverage='observed', metadata=None, legacy=False):
        raw = {'nodes': [{'location': '192.0.2.1', 'type': 'Node'}],
               'services': [{'location': '192.0.2.1:6443', 'service': 'API Server'}],
               'vulnerabilities': []}
        if coverage == 'inconclusive':
            raw.update(nodes=[], services=[])
        path = self.write('raw/' + name + '.json', raw)
        if not legacy:
            meta = {'status': 'success', 'run_id': 'fixture-scan', 'scanner_exit_code': 0,
                    'wrapper_exit_code': 0, 'payload_valid': True, 'raw_output_updated': True,
                    'output_sha256': common.sha256(path),
                    'coverage': {'status': coverage, 'diagnostics_incomplete': coverage == 'partial'}}
            meta.update(metadata or {})
            self.write('raw/' + name + '.meta.json', meta)
        return path, hunter.build_target(path)

    def check_chain(self, paths, targets, expected_status, expected_coverage):
        before = {path: path.read_bytes() for path in paths}
        normalized = hunter.normalized_report(targets, paths)
        self.assertEqual(normalized['status'], expected_status)
        self.assertEqual(normalized['coverage']['status'], expected_coverage)
        expected_exit = (1 if not targets or expected_status == 'error' else
                         3 if expected_status == 'partial' else 0)
        self.assertEqual(common.hunter_report_state(targets)['exit_code'], expected_exit)
        self.write('normalized/hunter.normalized.json', normalized)
        context = catalog.context_for('kube-hunter', self.root, {'stages': []})
        self.assertEqual(context['scan_status'], expected_status)
        self.assertEqual(context['coverage'], expected_coverage)
        html = hunter.build_html(targets, source_names=[p.name for p in paths], csv_name=None)
        self.assertIn('Trạng thái thu thập: <b>' + expected_status + '</b>', html)
        self.assertEqual({path: path.read_bytes() for path in paths}, before)
        return normalized

    def test_valid_observations_with_soft_failure_are_partial_without_missing_target(self):
        path, target = self.target('soft-failure', 'partial')
        self.assertFalse(target['missing'])
        self.assertEqual(len(target['services']), 1)
        self.assertTrue(target['scan']['coverage']['diagnostics_incomplete'])
        normalized = self.check_chain([path], [target], 'partial', 'partial')
        self.assertEqual(normalized['summary']['missing_targets'], 0)
        self.assertEqual(normalized['summary']['services'], 1)
        self.assertEqual(provenance.verify_references(normalized)['status'], 'verified')

    def test_inconclusive_observation_is_partial_without_missing_file(self):
        path, target = self.target('no-observations', 'inconclusive')
        self.assertFalse(target['missing'])
        self.check_chain([path], [target], 'partial', 'inconclusive')

    def test_all_observed_success_stays_success(self):
        pairs = [self.target('master'), self.target('worker')]
        self.check_chain([p for p, _ in pairs], [t for _, t in pairs], 'success', 'observed')

    def test_execution_errors_cannot_be_success_despite_observed_coverage(self):
        for metadata in ({'status': 'error'}, {'scanner_exit_code': 1}, {'payload_valid': False}):
            with self.subTest(fields=list(metadata)):
                path, target = self.target('failed', metadata=metadata)
                self.check_chain([path], [target], 'error', 'unknown')

    def test_one_failed_target_and_one_successful_target_are_partial(self):
        good_path, good = self.target('good')
        bad_path, bad = self.target('bad', metadata={'status': 'error'})
        self.assertFalse(good['missing'])
        self.assertTrue(bad['missing'])
        self.check_chain([good_path, bad_path], [good, bad], 'partial', 'partial')

    def test_legacy_without_metadata_remains_readable_but_unknown(self):
        path, target = self.target('legacy', legacy=True)
        self.assertFalse(target['missing'])
        self.check_chain([path], [target], 'unknown', 'unknown')

    def test_mixed_verified_and_legacy_targets_are_partial(self):
        good_path, good = self.target('verified')
        old_path, old = self.target('old', legacy=True)
        self.check_chain([good_path, old_path], [good, old], 'partial', 'partial')

    def test_empty_targets_are_unknown_not_success(self):
        self.check_chain([], [], 'unknown', 'unknown')


class ManifestIdentifierContract(LocalEvidence):
    def payload(self, identifiers):
        finding = {'Status': 'FAIL', 'Severity': 'HIGH', 'Message': 'pod is privileged',
                   'CauseMetadata': {'Resource': 'Pod/lab/app', 'StartLine': 3, 'EndLine': 4}}
        finding.update(identifiers)
        return {'status': 'success', 'run_id': 'manifest-fixture', 'trivy_result': {
            'SchemaVersion': 2, 'Results': [{'Target': 'pod.yaml', 'Misconfigurations': [finding]}]}}

    def check_chain(self, identifiers, expected):
        config = self.payload(identifiers)
        paths = [self.write('raw/kubesec.json', {}), self.write('raw/config.json', config),
                 self.write('raw/secret.json', {})]
        before = {path: path.read_bytes() for path in paths}
        contracts.validate_manifest_documents({}, config, {})
        sources = [{'path': str(path), 'sha256': common.sha256(path)} for path in paths]
        normalized = normalize_manifest.normalize({}, config, {}, source_files=sources)
        contracts.validate_manifest_normalized(normalized)
        self.assertEqual(normalized['misconfigs'][0]['check'], expected)
        self.assertEqual(normalized['report_inputs']['trivy']['trivy_result']['Results'][0]
                         ['Misconfigurations'][0]['ID'], expected)
        loaded = manifest.load_normalized(self.write('normalized/manifest.json', normalized))
        self.assertEqual(loaded['evidence_verification']['status'], 'verified')
        inputs = loaded['report_inputs']
        html = manifest.build_html(inputs['kubesec'], inputs['trivy'], inputs['secret'])
        self.assertIn(expected, html)
        rows = manifest.manifest_csv_rows(inputs['kubesec'], inputs['trivy'], inputs['secret'], normalized=loaded)
        self.assertEqual(rows['trivy_config'][0]['check_id'], expected)
        csv_path = self.root / 'report.csv'
        manifest.write_manifest_csv(csv_path, rows['trivy_config'])
        with csv_path.open(encoding='utf-8-sig', newline='') as stream:
            self.assertEqual(next(csv.DictReader(stream))['check_id'], expected)
        ref = loaded['misconfigs'][0]['raw_refs'][0]
        raw_finding = provenance.resolve_pointer(json.loads(paths[1].read_text()), ref['json_pointer'])
        self.assertEqual({k: raw_finding.get(k) for k in identifiers}, identifiers)
        self.assertEqual({path: path.read_bytes() for path in paths}, before)
        return loaded

    def test_id_only_raw_normalized_html_csv_and_evidence(self):
        self.check_chain({'ID': 'PRIMARY-CHECK'}, 'PRIMARY-CHECK')

    def test_avdid_only_raw_normalized_html_csv_and_evidence(self):
        self.check_chain({'AVDID': 'ALIAS-CHECK'}, 'ALIAS-CHECK')

    def test_id_precedes_avdid_when_both_exist(self):
        for alias in ('PRIMARY-CHECK', 'SECONDARY-CHECK'):
            with self.subTest(alias=alias):
                self.check_chain({'ID': 'PRIMARY-CHECK', 'AVDID': alias}, 'PRIMARY-CHECK')

    def test_null_empty_or_blank_primary_falls_back_to_avdid(self):
        for primary in (None, '', '   '):
            with self.subTest(primary=primary):
                self.check_chain({'ID': primary, 'AVDID': 'ALIAS-CHECK'}, 'ALIAS-CHECK')

    def test_missing_both_identifiers_is_rejected_before_normalized_output(self):
        for identifiers in ({}, {'ID': None, 'AVDID': None}, {'ID': ' ', 'AVDID': ''}):
            config = self.payload(identifiers)
            with self.assertRaisesRegex(ValueError, 'ID/AVDID'):
                contracts.validate_manifest_documents({}, config, {})
            with self.assertRaisesRegex(ValueError, 'ID/AVDID'):
                normalize_manifest.normalize({}, config, {})

    def test_invalid_identifier_types_are_not_hidden_by_valid_alias(self):
        for field in ('ID', 'AVDID'):
            for invalid in (False, 0, [], {}):
                identifiers = {'ID': 'PRIMARY-CHECK', 'AVDID': 'ALIAS-CHECK', field: invalid}
                with self.subTest(field=field, value_type=type(invalid).__name__):
                    with self.assertRaisesRegex(ValueError, '\\.' + field):
                        normalize_manifest.normalize({}, self.payload(identifiers), {})

    def test_id_and_avdid_aliases_dedupe_without_losing_occurrences(self):
        config = self.payload({'ID': 'SAME-CHECK'})
        second = copy.deepcopy(config['trivy_result']['Results'][0]['Misconfigurations'][0])
        second['AVDID'] = second.pop('ID')
        config['trivy_result']['Results'][0]['Misconfigurations'].append(second)
        normalized = normalize_manifest.normalize({}, config, {})
        contracts.validate_manifest_normalized(normalized)
        self.assertEqual(len(normalized['misconfigs']), 1)
        self.assertEqual(normalized['misconfigs'][0]['check'], 'SAME-CHECK')
        self.assertEqual(len(normalized['misconfigs'][0]['occurrences']), 2)
        self.assertEqual(len(normalized['misconfigs'][0]['raw_refs']), 2)

    def test_k8s_normalization_and_evidence_share_alias_precedence(self):
        result = self.payload({'ID': ' ', 'AVDID': 'ALIAS-CHECK'})['trivy_result']['Results'][0]
        raw = {'Resources': [{'Kind': 'Pod', 'Namespace': 'lab', 'Name': 'app', 'Results': [result]}]}
        path = self.write('raw/k8s.json', raw)
        normalized = normalize_k8s.normalize(raw, k8s_rules(), raw_source_info=provenance.raw_source(path))
        contracts.validate_k8s_normalized(normalized)
        self.assertEqual(normalized['misconfigs'][0]['check'], 'ALIAS-CHECK')
        self.assertEqual(provenance.verify_references(normalized)['status'], 'verified')


if __name__ == '__main__':
    unittest.main()
