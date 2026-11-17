"""Raw evidence references and collection contracts shared by the pipelines."""
from pathlib import Path
import hashlib
import html
import json
import re

from report_module.contracts import object_array, trivy_results, validate_k8s_payload, misconfiguration_id


def verified_run_id(scan):
    """A processing environment cannot establish the identity of an earlier scan."""
    scan = scan or {}
    run_id = scan.get("run_id")
    if (scan.get("verification") == "matched" and scan.get("status") == "success"
            and isinstance(run_id, str) and run_id.strip()):
        return run_id
    return None


def raw_source(path, scan=None):
    path = Path(path).expanduser().resolve()
    return {"file": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "run_id": verified_run_id(scan)}


def raw_reference(source, *tokens):
    """RFC 6901 pointer into the original file, before filtering or deduplication."""
    source = source or {}
    parts = [*source.get("prefix", ()), *tokens]
    pointer = "".join("/" + str(part).replace("~", "~0").replace("/", "~1") for part in parts)
    return {"file": source.get("file"), "sha256": source.get("sha256"),
            "json_pointer": pointer, "run_id": source.get("run_id")}


def references_json(refs):
    return json.dumps(refs or [], ensure_ascii=False, separators=(",", ":"))


def references_html(refs):
    """Render file/pointer/hash only; never read or render the referenced payload."""
    if not refs:
        return '<span class="small">Chưa có tham chiếu raw</span>'
    rows = []
    for ref in refs:
        label = (Path(ref["file"]).name if ref.get("file") else "(nguồn trong bộ nhớ)") + "#" + ref["json_pointer"]
        evidence = "Nguồn: " + str(ref.get("file") or "chưa xác minh")
        evidence += "; SHA-256: " + str(ref.get("sha256") or "chưa xác minh")
        evidence += "; scan run_id: " + str(ref.get("run_id") or "chưa có bằng chứng")
        evidence += "; run_id verification: " + str(ref.get('run_id_verification') or 'unverified')
        evidence += "; xác minh: " + str(ref.get("verification") or "unverified")
        rows.append('<code style="overflow-wrap:anywhere;white-space:normal" title="' + html.escape(evidence, quote=True) + '">'
                    + html.escape(label) + '</code> <span class="small">['
                    + html.escape(str(ref.get("verification") or "unverified")) + ']</span>')
    return "<br>".join(rows)


def resolve_pointer(document, pointer):
    """Strict RFC 6901, including the empty/root pointer and escaped keys."""
    if not isinstance(pointer, str) or (pointer and not pointer.startswith('/')) or re.search(r'~(?![01])', pointer):
        raise ValueError('Raw reference có JSON Pointer không hợp lệ')
    if not pointer:
        return document
    for token in pointer.split('/')[1:]:
        token = token.replace('~1', '/').replace('~0', '~')
        if isinstance(document, list):
            if not re.fullmatch(r'0|[1-9][0-9]*', token):
                raise ValueError('Raw reference có array index không hợp lệ')
            document = document[int(token)]
        elif isinstance(document, dict):
            document = document[token]
        else:
            raise ValueError('Raw reference đi qua scalar')
    return document


def verify_references(document):
    """Recheck source bytes/pointers at report time; never display raw values.

    A known hash/pointer mismatch rejects reporting. Unavailable historical files
    remain readable, with an explicit unavailable/unverified status on each ref.
    Cached verification fields in normalized data are never trusted.
    """
    sources, counts, source_run_ids = {}, {}, {}
    def visit(value, expected=None):
        expected = dict(expected or {})
        if isinstance(value, dict):
            for key, raw_key in (('cve', 'VulnerabilityID'), ('advisory_id', 'VulnerabilityID'),
                                 ('pkg', 'PkgName'), ('package', 'PkgName'), ('installed', 'InstalledVersion'),
                                 ('check', 'check'), ('rule_id', 'RuleID'), ('vid', 'vid'), ('owner', 'owner'),
                                 ('location', 'location'), ('service', 'service'), ('pkg_path', 'PkgPath'), ('file_path', 'FilePath')):
                if value.get(key):
                    expected[raw_key] = value[key]
            if value.get('target') and not ('image' in value and 'source_package' in value):
                expected['_target'] = value['target']
            for field in ('raw_refs', '_raw_refs'):
                if field in value:
                    for ref in object_array(value[field], field, nullable=False):
                        if not isinstance(ref.get('json_pointer'), str):
                            raise ValueError(field + ' thiếu JSON Pointer')
            if 'raw_ref' in value and (not isinstance(value['raw_ref'], dict) or not isinstance(value['raw_ref'].get('json_pointer'), str)):
                raise ValueError('raw_ref thiếu JSON Pointer')
            if 'json_pointer' in value and ('file' in value or 'sha256' in value):
                pointer = value.get('json_pointer')
                # Validate syntax even when the old source is unavailable.
                if not isinstance(pointer, str) or (pointer and not pointer.startswith('/')) or re.search(r'~(?![01])', pointer):
                    raise ValueError('Raw reference có JSON Pointer không hợp lệ')
                path, expected_hash = value.get('file'), value.get('sha256')
                if value.get('run_id') is not None and not isinstance(value['run_id'], str):
                    raise ValueError('Raw reference.run_id phải là string hoặc null')
                if path is not None and not isinstance(path, str):
                    raise ValueError('Raw reference.file phải là string hoặc null')
                if expected_hash is not None and (not isinstance(expected_hash, str) or not re.fullmatch(r'[a-fA-F0-9]{64}', expected_hash)):
                    raise ValueError('Raw reference.sha256 không hợp lệ')
                state = 'unavailable'
                if path:
                    if path not in sources:
                        try:
                            content = Path(path).read_bytes()
                            sources[path] = (hashlib.sha256(content).hexdigest(), json.loads(content))
                        except FileNotFoundError:
                            sources[path] = None
                        except (OSError, ValueError):
                            raise ValueError('Không đọc/parse được nguồn raw reference') from None
                    source = sources[path]
                    if source is not None:
                        if expected_hash and source[0].lower() != expected_hash.lower():
                            raise ValueError('SHA-256 raw reference không khớp; dừng xuất evidence')
                        try:
                            raw = resolve_pointer(source[1], pointer)
                            if not isinstance(raw, dict):
                                raise ValueError('Pointer phải trỏ tới object evidence')
                        except (KeyError, IndexError, ValueError, TypeError):
                            raise ValueError('JSON Pointer raw reference không khớp; dừng xuất evidence') from None
                        for key, want in expected.items():
                            if key in ('owner', '_target'):
                                continue
                            have = misconfiguration_id(raw, 'Raw reference') if key == 'check' else raw.get(key)
                            if have != want:
                                raise ValueError('Raw reference trỏ tới bản ghi khác finding; dừng xuất evidence')
                        if expected.get('_target') and '/Results/' in pointer:
                            prefix, rest = pointer.split('/Results/', 1)
                            result = resolve_pointer(source[1], prefix + '/Results/' + rest.split('/')[0])
                            if result.get('Target') != expected['_target']:
                                raise ValueError('Raw reference không khớp target của finding')
                        if expected.get('owner') and '/Resources/' in pointer:
                            parent_pointer = pointer.split('/Resources/', 1)[0] + '/Resources/' + pointer.split('/Resources/', 1)[1].split('/')[0]
                            resource = resolve_pointer(source[1], parent_pointer)
                            owner = '/'.join(str(resource.get(k) or '') for k in ('Kind', 'Namespace', 'Name'))
                            if not resource.get('Namespace'):
                                owner = '/'.join(str(resource.get(k) or '') for k in ('Kind', 'Name'))
                            alternate = '/'.join(str(resource.get(k) or '') for k in ('Kind', 'Namespace', 'Name'))
                            if expected['owner'] not in (owner, alternate):
                                raise ValueError('Raw reference không khớp owner của finding')
                        state = 'verified' if expected_hash else 'pointer_only_no_hash'
                        if path not in source_run_ids:
                            recorded = source[1].get('run_id') if isinstance(source[1], dict) else None
                            try:
                                meta = json.loads(Path(path).with_suffix('.meta.json').read_text())
                                if (isinstance(meta, dict) and meta.get('output_sha256') == source[0] and meta.get('status') == 'success'):
                                    recorded = meta.get('run_id') or recorded
                            except (OSError, ValueError):
                                pass
                            source_run_ids[path] = recorded if isinstance(recorded, str) and recorded else None
                        recorded = source_run_ids[path]
                        if recorded and value.get('run_id') and recorded != value['run_id']:
                            raise ValueError('Scan run ID raw reference không khớp nguồn')
                        value['run_id_verification'] = 'verified' if recorded and value.get('run_id') == recorded else 'unavailable'
                value['verification'] = state
                counts[state] = counts.get(state, 0) + 1
                return
            for child in value.values():
                visit(child, expected)
        elif isinstance(value, list):
            for child in value:
                visit(child, expected)
    visit(document)
    # Check declared raw totals as well as individual pointers. Otherwise an
    # empty but structurally valid normalized file could hide a nonempty source.
    def source_document(path, fingerprint):
        if not path or not fingerprint:
            return None
        if not isinstance(path, str) or not isinstance(fingerprint, str) or not re.fullmatch(r'[a-fA-F0-9]{64}', fingerprint):
            raise ValueError('Định danh nguồn/hash normalized không hợp lệ')
        if path not in sources:
            try:
                content = Path(path).read_bytes()
                sources[path] = (hashlib.sha256(content).hexdigest(), json.loads(content))
            except FileNotFoundError:
                sources[path] = None
            except (OSError, ValueError):
                raise ValueError('Không đọc được nguồn raw của normalized') from None
        if sources[path] is None:
            return None
        if sources[path][0].lower() != fingerprint.lower():
            raise ValueError('Hash nguồn normalized không khớp raw')
        if not isinstance(sources[path][1], dict):
            raise ValueError('Raw nguồn normalized phải có root object')
        return sources[path][1]
    if isinstance(document, dict):
        schema, summary = document.get('schema'), document.get('summary') or {}
        scan = document.get('scan') or {}
        raw = source_document(document.get('source_file') or scan.get('output_path'),
                              document.get('source_sha256') or scan.get('output_sha256'))
        if raw is not None and schema in ('trivy-normalized/1', 1):
            if schema == 'trivy-normalized/1':
                payload = raw.get('trivy_result') if 'trivy_result' in raw else raw
                actual = sum(len(row.get('Vulnerabilities') or []) for row in trivy_results(payload))
                if summary.get('raw_findings', {}).get('count') != actual:
                    raise ValueError('Raw vulnerability count không khớp nguồn Image')
                occurrences = [c.get('raw_record_count') for g in document.get('groups', []) for c in g.get('cves', [])]
                if all(type(n) is int for n in occurrences) and sum(occurrences) != actual:
                    raise ValueError('Image occurrence count làm mất bản ghi raw')
            else:
                validate_k8s_payload(raw)
                results = [r for owner in raw['Resources'] for r in owner.get('Results') or []]
                for field, key in (('Vulnerabilities', 'raw_vulnerability_entries'), ('Misconfigurations', 'raw_misconfig_fail')):
                    actual = sum(1 for result in results for item in result.get(field) or []
                                 if field == 'Vulnerabilities' or str(item.get('Status') or 'FAIL').upper() == 'FAIL')
                    if summary.get(key) != actual:
                        raise ValueError('Raw count K8s không khớp nguồn')
                    rows = document.get('vulnerabilities' if field == 'Vulnerabilities' else 'misconfigs', [])
                    if all(type(row.get('occurrences')) is int for row in rows) and sum(row['occurrences'] for row in rows) != actual:
                        raise ValueError('K8s occurrence count làm mất bản ghi raw')
        if schema == 'manifest-normalized/1':
            for index, item in enumerate(object_array(document.get('source_files'), 'source_files')):
                source = source_document(item.get('path'), item.get('sha256'))
                if source is None or index == 0:
                    continue
                payload = source.get('trivy_result') if 'trivy_result' in source else source
                field, key = ('Misconfigurations', 'raw_misconfig_fail') if index == 1 else ('Secrets', 'raw_secret_records')
                actual = sum(1 for result in trivy_results(payload) for finding in result.get(field) or []
                             if field == 'Secrets' or str(finding.get('Status') or 'FAIL').upper() == 'FAIL')
                if summary.get(key) != actual:
                    raise ValueError('Raw count Manifest không khớp nguồn')
                if index == 1:
                    occurrence_count = sum(len(row.get('occurrences') or []) for row in document.get('misconfigs', []))
                else:
                    occurrence_count = sum(row.get('occurrences', 0) for row in document.get('secrets', []))
                if occurrence_count != actual:
                    raise ValueError('Manifest occurrence count làm mất bản ghi raw')
    return {'status': 'verified' if counts and set(counts) == {'verified'} else 'unverified',
            'references': counts, 'note': 'Hash kiểm tra tính nhất quán, không xác thực nguồn scanner.'}
