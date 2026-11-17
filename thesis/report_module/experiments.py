"""Offline before/after comparisons for the existing image and K8s pipelines.

Disappearance is called 'no longer reported'. Support for remediation additionally
requires comparable observed scan conditions and an actual package/config change.
"""
import hashlib
import json
from pathlib import Path

from report_module.common import read_scan_metadata, processing_run_id, now_iso, sha256
from report_module.contracts import validate_k8s_normalized, validate_image_payload
from report_module.normalize.normalize_image import normalize, SCHEMA
from report_module.image_cluster_comparison import image_identity
from report_module.provenance import verify_references
from report_module.privacy import sanitized


def facts(scan):
    before = (scan.get('tool_before') or {}).get('data') or {}
    after = (scan.get('tool_after') or {}).get('data') or {}
    db = before.get('VulnerabilityDB') or {}
    # DownloadedAt can differ for the same DB snapshot; UpdatedAt/Version may not.
    identity = {key: db.get(key) for key in ('Version', 'UpdatedAt')}
    after_db = after.get('VulnerabilityDB') or {}
    stable = bool(identity.get('UpdatedAt')) and all(after_db.get(key) == value for key, value in identity.items())
    verified = (scan.get('verification') == 'matched' and scan.get('status') == 'success'
                and scan.get('scanner_exit_code') == 0 and scan.get('payload_valid') is True
                and scan.get('raw_output_updated') is True)
    try:
        verified = verified and sha256(scan['output_path']) == scan['output_sha256']
    except (OSError, KeyError, TypeError):
        verified = False
    command = scan.get('command') or []
    flags, skip = [], False
    for token in command[:-1]:
        if skip:
            skip = False
            continue
        if token in ('--output', '-o'):
            skip = True
        else:
            flags.append(token)
    return {'tool_version': before.get('Version'), 'database': identity,
            'database_observed_stable': stable, 'configuration': scan.get('configuration'),
            'options': scan.get('requested_options'), 'command': scan.get('command'),
            'scanner_flags': flags, 'verified_success': verified,
            'coverage': scan.get('coverage'), 'run_id': scan.get('run_id')}


def condition_differences(left, right):
    reasons = []
    for side, value in (('before', left), ('after', right)):
        if not value['verified_success']:
            reasons.append(side + ': scan metadata/hash chưa xác minh thành công')
        if not value['tool_version'] or not value['database_observed_stable']:
            reasons.append(side + ': thiếu hoặc thay đổi snapshot tool/DB')
        if value['configuration'] is None:
            reasons.append(side + ': thiếu snapshot cấu hình/ignore')
        if not value['scanner_flags']:
            reasons.append(side + ': thiếu lệnh/flags scanner')
    for key in ('tool_version', 'database', 'configuration', 'options', 'scanner_flags'):
        if left[key] != right[key]:
            reasons.append('Điều kiện thay đổi: ' + key)
    return reasons


def image_inventory(raw):
    inventory = {}
    for result in raw.get('Results') or []:
        target = 'os:' + str(result.get('Type') or '') if result.get('Class') == 'os-pkgs' else result.get('Target', '')
        for pkg in result.get('Packages') or []:
            name = pkg.get('SrcName') or pkg.get('Name')
            if not name:
                continue
            version = pkg.get('SrcVersion') or pkg.get('Version') or ''
            if pkg.get('SrcVersion') and pkg.get('SrcRelease'):
                version += '-' + str(pkg['SrcRelease'])
            if pkg.get('SrcVersion') and pkg.get('SrcEpoch'):
                version = str(pkg['SrcEpoch']) + ':' + version
            key = json.dumps([result.get('Type'), target, name], separators=(',', ':'))
            inventory.setdefault(key, set()).add(version)
    return {key: sorted(versions) for key, versions in sorted(inventory.items())}


def image_findings(raw):
    out = {}
    normalized = normalize(raw)
    for group in normalized['groups']:
        target = 'os:' + str(group.get('package_type') or '') if group['kind'] == 'os' else group['target']
        for advisory in group['cves']:
            key = json.dumps([group.get('package_type'), target, group['source_package'], advisory['cve']], separators=(',', ':'))
            package_key = json.dumps([group.get('package_type'), target, group['source_package']], separators=(',', ':'))
            out.setdefault(key, []).append({'advisory': advisory['cve'], 'package': group['source_package'],
                'installed': group['installed_source_version'], 'fixed': advisory['fixed'],
                'severity': advisory['severity'], 'package_key': package_key})
    return out


def compare_images(before_path, after_path):
    paths = [Path(before_path), Path(after_path)]
    raw = [validate_image_payload(json.loads(p.read_text())) for p in paths]
    conditions = [facts(read_scan_metadata(p)) for p in paths]
    reasons = condition_differences(*conditions)
    inventories = [image_inventory(d) for d in raw]
    identities = [image_identity(d.get('Metadata') or {}) for d in raw]
    if not all(identity['digest'] for identity in identities):
        reasons.append('Thiếu repo digest xác minh nội dung image')
    scopes = [{(r.get('Class'), r.get('Type'), 'os' if r.get('Class') == 'os-pkgs' else r.get('Target'))
               for r in d.get('Results') or []} for d in raw]
    if scopes[0] != scopes[1]:
        reasons.append('Phạm vi/target scanner thay đổi')
    findings = [image_findings(d) for d in raw]
    removed = []
    for key in sorted(findings[0].keys() - findings[1].keys()):
        pkg_key = findings[0][key][0]['package_key']
        old, new = inventories[0].get(pkg_key), inventories[1].get(pkg_key)
        affected_versions = {item['installed'] for item in findings[0][key]}
        changed = bool(old and new and old != new and '' not in affected_versions and affected_versions.isdisjoint(new))
        identity_changed = identities[0]['digest'] != identities[1]['digest']
        status = ('supported_by_rescan_and_package_change' if not reasons and changed and identity_changed
                  else 'package_not_reported_requires_runtime_verification' if not new
                  else 'insufficient_evidence_of_remediation')
        removed.append({'key': key, 'before': findings[0][key], 'after_package_versions': new, 'assessment': status})
    package_changes = [{'key': key, 'before': inventories[0].get(key), 'after': inventories[1].get(key)}
                       for key in sorted(inventories[0].keys() | inventories[1].keys())
                       if inventories[0].get(key) != inventories[1].get(key)]
    return {'schema': 'image-before-after/1', 'processing_run_id': processing_run_id(), 'generated_at': now_iso(),
            'normalizer_sha256': sha256(Path(normalize.__code__.co_filename)),
            'comparison_algorithm_sha256': sha256(Path(__file__)),
            'inputs': [{'path': str(p.resolve()), 'sha256': sha256(p)} for p in paths],
            'identities': identities, 'conditions': conditions, 'comparison_limitations': reasons,
            'status': 'observed_conditions_equivalent' if not reasons else 'requires_review',
            'package_changes': package_changes, 'no_longer_reported': removed,
            'still_reported': [{'key': k, 'before': findings[0][k], 'after': findings[1][k]}
                               for k in sorted(findings[0].keys() & findings[1].keys())],
            'newly_reported': [findings[1][k] for k in sorted(findings[1].keys() - findings[0].keys())],
            'note': 'Không suy package pip đã bị gỡ vì advisory biến mất. Cần probe Python import và kiểm thử chức năng sau rebuild; snapshot metadata không chứng minh DB bất biến tuyệt đối.'}


def compare_k8s(before, after):
    for document in (before, after):
        validate_k8s_normalized(document)
        verify_references(document)
    conditions = [facts(document.get('scan') or {}) for document in (before, after)]
    reasons = condition_differences(*conditions)
    for key in ('cluster', 'rules_sha256', 'normalization_version', 'resource_inventory'):
        if not before.get(key) or before.get(key) != after.get(key):
            reasons.append('Thiếu hoặc thay đổi: ' + key)
    for document in (before, after):
        if (document.get('scan') or {}).get('coverage', {}).get('status') != 'complete':
            reasons.append('Collector/coverage chưa đầy đủ')
    def rows(document):
        result = {}
        for kind, fields in (('misconfigs', ('owner', 'check', 'container', 'scope', 'target')),
                             ('vulnerabilities', ('owner', 'cve', 'pkg', 'container', 'target', 'pkg_type'))):
            for row in document[kind]:
                identity = json.dumps([kind, *[row.get(f, '') for f in fields]], separators=(',', ':'))
                result.setdefault(identity, []).append({key: row.get(key) for key in
                    ('severity', 'disposition', 'installed', 'fixed', 'status', 'rule', 'classification_status', 'raw_refs')})
        return result
    left, right = rows(before), rows(after)
    return {'schema': 'k8s-before-after/1', 'processing_run_id': processing_run_id(),
            'comparison_limitations': sorted(set(reasons)), 'conditions': conditions,
            'no_longer_reported': [{'key': k, 'before': left[k], 'assessment': 'requires_configuration_evidence'} for k in sorted(left.keys() - right.keys())],
            'still_reported': [{'key': k, 'before': left[k], 'after': right[k]} for k in sorted(left.keys() & right.keys())],
            'newly_reported': [{'key': k, 'after': right[k]} for k in sorted(right.keys() - left.keys())],
            'note': 'Đổi nhãn/phiên bản/gộp không tự chứng minh khắc phục; ghép với manifest/config hash và evidence trên node.'}
