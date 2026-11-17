#!/usr/bin/env python3
"""Run the offline suite and preserve per-case, syntax and import evidence."""
import argparse
import ast
import inspect
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


class RecordedResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.records = {}

    def startTest(self, test):
        super().startTest(test)
        record = {'id': test.id(), 'status': 'RUNNING', 'started_clock': time.monotonic()}
        try:
            method = getattr(test, test._testMethodName)
            path = Path(inspect.getsourcefile(method))
            code, line = inspect.getsourcelines(method)
            record.update(file=str(path.relative_to(ROOT)), line=line,
                input_definition='Fixture/mock và tham số xác định trong hàm test tại vị trí nguồn.',
                expected_assertions=[ast.unparse(node) for node in ast.walk(ast.parse(textwrap.dedent(''.join(code))))
                    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name) and node.func.value.id == 'self'
                    and node.func.attr.startswith('assert')])
        except (OSError, TypeError, AttributeError, ValueError):
            record['input_definition'] = 'Test module import/loader'
        self.records[test.id()] = record

    def addSuccess(self, test):
        super().addSuccess(test)
        if self.records[test.id()]['status'] == 'RUNNING':
            self.records[test.id()]['status'] = 'PASS'

    def addFailure(self, test, error):
        super().addFailure(test, error)
        self.records[test.id()]['status'] = 'FAIL'

    def addError(self, test, error):
        super().addError(test, error)
        self.records[test.id()]['status'] = 'BLOCKED' if issubclass(error[0], ImportError) else 'FAIL'

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self.records[test.id()].update(status='BLOCKED', reason=reason)

    def addSubTest(self, test, subtest, error):
        super().addSubTest(test, subtest, error)
        if error:
            self.records[test.id()]['status'] = 'FAIL'

    def stopTest(self, test):
        record = self.records[test.id()]
        record['duration_seconds'] = round(time.monotonic() - record.pop('started_clock'), 6)
        record['actual'] = ('Các assertion đã chạy và được thỏa mãn.' if record['status'] == 'PASS'
                            else 'Xem runner.log; không ghi giá trị secret vào bảng kết quả.')
        super().stopTest(test)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', type=Path, required=True, help='Thư mục mới, không ghi đè.')
    args = parser.parse_args(argv)
    if args.output_dir.exists():
        parser.error('Thư mục kết quả đã tồn tại')
    args.output_dir.mkdir(parents=True, mode=0o700)
    workspace = args.output_dir.resolve() / 'workspaces'
    workspace.mkdir()
    os.environ.update(TMPDIR=str(workspace), PYTHONDONTWRITEBYTECODE='1')
    tempfile.tempdir = str(workspace)
    os.chdir(ROOT)
    with (args.output_dir / 'runner.log').open('w') as log:
        suite = unittest.defaultTestLoader.discover(str(ROOT / 'tests'))
        result = unittest.TextTestRunner(stream=log, verbosity=2, resultclass=RecordedResult).run(suite)
    records = list(result.records.values())
    summary = {'executed': result.testsRun, 'PASS': sum(r['status'] == 'PASS' for r in records),
               'FAIL': sum(r['status'] == 'FAIL' for r in records), 'BLOCKED': sum(r['status'] == 'BLOCKED' for r in records),
               'records': records}
    (args.output_dir / 'tests.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2) + '\n')
    python_files = sorted(p for folder in ('scanners', 'report_module', 'tools', 'tests')
                          for p in (ROOT / folder).rglob('*.py') if '__pycache__' not in p.parts)
    syntax = []
    for path in python_files:
        try:
            compile(path.read_text(), str(path), 'exec')  # no pyc and no execution
            syntax.append({'file': str(path.relative_to(ROOT)), 'status': 'PASS', 'check': 'Python compile'})
        except SyntaxError:
            syntax.append({'file': str(path.relative_to(ROOT)), 'status': 'FAIL', 'check': 'Python compile'})
    for path in [ROOT / 'health_check.sh', *sorted((ROOT / 'scripts').glob('*.sh'))]:
        proc = subprocess.run(['bash', '-n', str(path)], capture_output=True, text=True)
        syntax.append({'file': str(path.relative_to(ROOT)), 'status': 'PASS' if proc.returncode == 0 else 'FAIL', 'check': 'bash -n'})
    (args.output_dir / 'syntax.json').write_text(json.dumps(syntax, indent=2) + '\n')
    imports = []
    for path in python_files:
        if 'tests' in path.relative_to(ROOT).parts:
            continue
        module = '.'.join(path.relative_to(ROOT).with_suffix('').parts)
        proc = subprocess.run([sys.executable, '-B', '-c', 'import importlib; importlib.import_module(__import__("sys").argv[1])', module],
                              cwd=ROOT, capture_output=True, text=True)
        imports.append({'module': module, 'status': 'PASS' if proc.returncode == 0 else 'BLOCKED', 'exit_code': proc.returncode})
    (args.output_dir / 'imports.json').write_text(json.dumps(imports, indent=2) + '\n')
    rows = ['# Danh sách test và kết quả thực thi', '', 'Đầu vào xác định trong fixture/mock tại link nguồn; expected là các assertion thực tế. Bản JSON giữ đầy đủ assertion, thời gian và vị trí.', '',
            '| Test / module kiểm thử | Đầu vào | Kỳ vọng | Thực tế | Trạng thái |', '|---|---|---|---|---|']
    for record in records:
        expected = '; '.join(record.get('expected_assertions', [])[:3]).replace('|', '\\|')
        source = os.path.relpath(ROOT / record.get('file', 'tests'), args.output_dir)
        rows.append('| `' + record['id'] + '` | [' + record.get('file', 'loader') + ':' + str(record.get('line', 0)) + ']('
                    + source + '#L' + str(record.get('line', 0)) + ') | ' + expected + ' | ' + record['actual'] + ' | ' + record['status'] + ' |')
    (args.output_dir / 'testcases.md').write_text('\n'.join(rows) + '\n')
    print(json.dumps({k: v for k, v in summary.items() if k != 'records'}))
    print('Syntax:', len(syntax), '; import:', len(imports))
    return 0 if result.wasSuccessful() and not any(r['status'] != 'PASS' for r in syntax + imports) else 1


if __name__ == '__main__':
    raise SystemExit(main())
