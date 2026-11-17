#!/usr/bin/env python3
"""Normalize manifest scanner evidence, preserving resource/container scope and execution state."""
import argparse
from collections import Counter
import copy
import hashlib
import json
from pathlib import Path
import re
import sys
import time
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from report_module.sessions import (
    session_entrypoint,
    output_file as session_file,
    ensure_new_files,
    record_inputs,
)
from report_module.common import atomic_json, now_iso, new_run_id, sha256, processing_run_id
from report_module.provenance import object_array, trivy_results, raw_reference
from report_module.contracts import validate_manifest_documents, validate_manifest_normalized, misconfiguration_id
from report_module.privacy import sanitized, secret_values

SCHEMA = 'manifest-normalized/1'
SEVERITIES = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')
RANK = {name: index for index, name in enumerate(SEVERITIES)}


def fingerprint(parts):
    return hashlib.sha256(json.dumps(parts, ensure_ascii=False, separators=(',', ':')).encode()).hexdigest()[:20]


def scope_of(message):
    match = re.search(r'\bcontainer\s+[\'\"]([^\'\"]+)[\'\"]', message, re.I)
    scope = 'container' if re.search(r'\bcontainer\b', message, re.I) else 'pod' if re.search(r'\bpod\b', message, re.I) else 'resource'
    return scope, match[1] if match else ''


def severity(value):
    value = str(value or 'UNKNOWN').upper()
    return value if value in RANK else 'UNKNOWN'


def source_contexts(documents):
    """Read source positions only when inventory SHA-256 still matches the YAML."""
    import yaml
    contexts = {}
    seen = set()
    seen_nodes = set()
    def value(node, name):
        if isinstance(node, yaml.MappingNode):
            return next((v for k, v in node.value if k.value == name), None)
        return None
    def scalar(node):
        return node.value if isinstance(node, yaml.ScalarNode) else ''
    def containers(node, out):
        if id(node) in seen_nodes:
            return
        seen_nodes.add(id(node))
        if isinstance(node, yaml.MappingNode):
            for key, child in node.value:
                if key.value in ('containers', 'initContainers', 'ephemeralContainers') and isinstance(child, yaml.SequenceNode):
                    for container in child.value:
                        out.append({'name': scalar(value(container, 'name')), 'start': container.start_mark.line + 1,
                                    'end': container.end_mark.line + 1})
                containers(child, out)
        elif isinstance(node, yaml.SequenceNode):
            for child in node.value:
                containers(child, out)
    for document in documents:
        for item in document.get('expected_files') or []:
            path = Path(item.get('path') or '')
            if str(path) in seen:
                continue
            seen.add(str(path))
            try:
                if not path.is_file() or sha256(path) != item.get('sha256'):
                    continue
                records = []
                for node in yaml.compose_all(path.read_text(), Loader=yaml.SafeLoader):
                    if not isinstance(node, yaml.MappingNode):
                        continue
                    meta = value(node, 'metadata')
                    owner = '/'.join((scalar(value(node, 'kind')), scalar(value(meta, 'namespace')), scalar(value(meta, 'name'))))
                    record = {'resource': owner, 'start': node.start_mark.line + 1,
                              'end': node.end_mark.line + 1, 'containers': []}
                    seen_nodes.clear()
                    containers(node, record['containers'])
                    records.append(record)
                contexts[str(path)] = records
                relative = item.get('relative_path')
                if relative:
                    contexts[relative] = records
            except (OSError, ValueError, yaml.YAMLError):
                continue
    return contexts


def normalize(kubesec, config, secret, *, source_files=None):
    started = time.monotonic()
    validate_manifest_documents(kubesec, config, secret)
    known = secret_values([kubesec, config, secret])
    documents = {name: sanitized(copy.deepcopy(value), known)
                 for name, value in (('kubesec', kubesec), ('trivy', config), ('secret', secret))}
    sources = source_files or []
    source_by_tool = {name: ({"file": sources[index].get("path"), "sha256": sources[index].get("sha256"),
                             "run_id": documents[name].get('run_id'),
                             "prefix": sources[index].get('payload_prefix', [] if name == 'kubesec' else ['trivy_result'])}
                            if index < len(sources) else {'prefix': [] if name == 'kubesec' else ['trivy_result']})
                      for index, name in enumerate(("kubesec", "trivy", "secret"))}
    # Only IDs actually recorded in raw envelopes; legacy sources remain null.
    for record_index, record in enumerate(documents['kubesec'].get('results') or []):
        for scan_index, scan in enumerate(object_array(record.get('scan'), 'kubesec.scan')):
            scoring = scan.get('scoring') or {}
            if not isinstance(scoring, dict):
                raise ValueError('kubesec.scoring phải là object')
            for group, checks in scoring.items():
                for check_index, check in enumerate(object_array(checks, 'kubesec.scoring.' + group)):
                    check['_raw_refs'] = [raw_reference(source_by_tool['kubesec'], 'results', record_index,
                                                       'scan', scan_index, 'scoring', group, check_index)]
    contexts = source_contexts((kubesec, config, secret))
    config_rows, secret_rows = {}, {}
    raw_config = raw_secrets = 0
    for result_index, result in enumerate((documents['trivy'].get('trivy_result') or {}).get('Results') or []):
        selected = []
        for finding_index, item in enumerate(result.get('Misconfigurations') or []):
            if str(item.get('Status') or 'FAIL').upper() != 'FAIL':
                continue
            raw_config += 1
            check = misconfiguration_id(item)
            # Canonicalize only the sanitized working copy, never the raw file.
            item['ID'] = check
            ref = raw_reference(source_by_tool['trivy'], 'Results', result_index,
                                'Misconfigurations', finding_index)
            message = ' '.join(str(item.get('Message') or '').split())
            scope, container = scope_of(message)
            cause = item.get('CauseMetadata') or {}
            resource = cause.get('Resource')
            start = cause.get('StartLine')
            if isinstance(start, int):
                for context in contexts.get(str(result.get('Target')), []):
                    if context['start'] <= start < context['end']:
                        resource = context['resource']
                        for candidate in context['containers']:
                            if candidate['start'] <= start < candidate['end']:
                                container = candidate['name']
                                if scope == 'resource':
                                    scope = 'container'
                        break
            # Unknown owners/containers must not collapse different source positions.
            fallback = [start, cause.get('EndLine')] if not resource or (scope == 'container' and not container) else None
            parts = [result.get('Target'), resource, check, scope, container, message, fallback]
            key = fingerprint(parts)
            row = config_rows.get(key)
            if row is None:
                row = {'fingerprint': key, 'target': result.get('Target'), 'check': check,
                       'resource': resource, 'scope': scope, 'container': container, 'message': message,
                       'severity': severity(item.get('Severity')), 'occurrences': [], 'raw_refs': [], 'finding': item}
                config_rows[key] = row
                selected.append(item)
            else:
                # Keep representative fields and severity consistent when policies repeat a finding.
                if RANK[severity(item.get('Severity'))] < RANK[row['severity']]:
                    row['finding'].update(item)
                    row['severity'] = severity(item.get('Severity'))
            row['raw_refs'].append(ref)
            row['finding']['_raw_refs'] = row['raw_refs']
            row['occurrences'].append({'target': result.get('Target'), 'scope': scope,
                                       'start': cause.get('StartLine'), 'end': cause.get('EndLine'),
                                       'severity': severity(item.get('Severity')), 'message': message,
                                       'raw_ref': ref})
        result['Misconfigurations'] = selected
    for result_index, result in enumerate((documents['secret'].get('trivy_result') or {}).get('Results') or []):
        selected = []
        for finding_index, item in enumerate(result.get('Secrets') or []):
            raw_secrets += 1
            ref = raw_reference(source_by_tool['secret'], 'Results', result_index,
                                'Secrets', finding_index)
            key = fingerprint([result.get('Target'), item.get('RuleID'), item.get('StartLine'), item.get('EndLine')])
            if key not in secret_rows:
                secret_rows[key] = {'fingerprint': key, 'target': result.get('Target'),
                    'rule_id': item.get('RuleID'), 'severity': severity(item.get('Severity')),
                    'title': item.get('Title'), 'category': item.get('Category'),
                    'start': item.get('StartLine'), 'end': item.get('EndLine'), 'occurrences': 0, 'raw_refs': []}
                item['_raw_refs'] = secret_rows[key]['raw_refs']
                selected.append(item)
            secret_rows[key]['raw_refs'].append(ref)
            secret_rows[key]['occurrences'] += 1
            secret_rows[key]['severity'] = min((secret_rows[key]['severity'], severity(item.get('Severity'))), key=RANK.get)
        result['Secrets'] = selected
    misconfigs, secrets = list(config_rows.values()), list(secret_rows.values())
    for row in misconfigs:
        row['finding']['Severity'] = row['severity']
        row['finding']['Occurrences'] = len(row['occurrences'])
    counter = lambda rows: {s: sum(row['severity'] == s for row in rows) for s in SEVERITIES}
    summary = {'raw_misconfig_fail': raw_config, 'misconfig_after_dedupe': len(misconfigs),
               'raw_secret_records': raw_secrets, 'secret_after_dedupe': len(secrets),
               'config_severity': counter(misconfigs), 'secret_severity': counter(secrets)}
    for name, count in (('trivy', len(misconfigs)), ('secret', len(secrets))):
        # Keep an absent input empty: adding summary-only fields would make
        # the privacy filter mistake the structural secret slot for a value.
        if not documents[name]:
            continue
        documents[name]['security_summary'] = {'finding_count': count,
            'severity_counts': summary['config_severity' if name == 'trivy' else 'secret_severity']}
    executions = {}
    for name, document in documents.items():
        executions[name] = {k: document.get(k) for k in ('status', 'execution_status', 'exit_code', 'payload_valid', 'complete')}
        if name == 'kubesec':
            executions[name]['resources'] = [{k: record.get(k) for k in ('target_object', 'status', 'exit_code', 'payload_valid')}
                                               for record in document.get('results') or []]
    for result in (documents['secret'].get('trivy_result') or {}).get('Results') or []:
        for item in result.get('Secrets') or []:
            key = fingerprint([result.get('Target'), item.get('RuleID'), item.get('StartLine'), item.get('EndLine')])
            item['Severity'] = secret_rows[key]['severity']
    processing_id = processing_run_id()
    scan_ids = {d.get('run_id') for d in (kubesec, config, secret) if d.get('run_id')}
    unresolved = sorted({item['path'] for doc in (kubesec, config, secret) for item in doc.get('expected_files') or []
                         if item['path'] not in contexts})
    normalized = {'schema': SCHEMA, 'run_id': processing_id, 'processing_run_id': processing_id,
            'scan_run_id': next(iter(scan_ids)) if len(scan_ids) == 1 else None, 'generated_at': now_iso(),
            'processing_duration_seconds': round(time.monotonic() - started, 6),
            'source_files': source_files or [], 'summary': summary, 'executions': executions,
            'unverified_manifest_contexts': unresolved,
            'coverage': {'config': documents['trivy'].get('coverage'), 'secret': documents['secret'].get('coverage')},
            'misconfigs': sorted(misconfigs, key=lambda row: (RANK[row['severity']], row['fingerprint'])),
            'secrets': secrets, 'report_inputs': documents,
            'warnings': ['Secret Match/Code và diagnostics thô không được đưa vào artifact chuẩn hóa.',
                         'Nguồn YAML thiếu/hash đổi không được dùng để suy resource/container; xem unverified_manifest_contexts.',
                         'Đơn vị gộp gồm target, resource, check, scope Pod/Container, container và message; không gộp chỉ theo check ID.']}
    validate_manifest_normalized(normalized)
    return normalized


@session_entrypoint("normalize-manifest")
def main():
    parser = argparse.ArgumentParser(description='Chuẩn hóa JSON manifest trước khi sinh báo cáo')
    parser.add_argument('--kubesec', type=Path, required=True)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--secret', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    record_inputs(args.kubesec, args.config, args.secret)
    try:
        paths = [args.kubesec, args.config, args.secret]
        sources = [{'path': str(path.resolve()), 'sha256': sha256(path)} for path in paths]
        result = normalize(*(json.loads(path.read_text()) for path in paths), source_files=sources)
        args.output = session_file(args.output)
        ensure_new_files(args.output)
        atomic_json(args.output, result)
        print('Manifest normalized:', result['summary'], '->', args.output)
        return 0
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print('[ERROR]', exc, file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
