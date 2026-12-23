import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from checker import load_manifest

HERE = Path(__file__).resolve().parents[1]


def ambiguous_policy():
    m = json.loads((HERE / 'manifest.example.json').read_text(encoding='utf-8'))
    m['captures'] = m['captures'][:1]
    for asset in m['captures'][0]['assets']:
        asset['copies'] = asset['copies'][:1]
    m['minimum_copies'] = 1
    return json.dumps(m).replace('"minimum_copies": 1', '"minimum_copies": 2, "minimum_copies": 1')


class StrictManifestTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'manifest.json'

    def test_conflicting_policy_rejected_by_checker(self):
        self.path.write_text(ambiguous_policy(), encoding='utf-8')
        run = subprocess.run([sys.executable, str(HERE / 'checker.py'), str(self.path), str(HERE / "fixtures")],
                             capture_output=True, text=True, timeout=10)
        self.assertEqual(run.returncode, 2, run)
        self.assertEqual(run.stdout, '')
        self.assertIn('duplicate JSON member', run.stderr)

    def test_conflicting_policy_rejected_by_demo_before_retrieval(self):
        self.path.write_text(ambiguous_policy(), encoding='utf-8')
        run = subprocess.run([sys.executable, str(HERE / 'demo_report.py'),
                              self.tmp.name, str(HERE / 'evidence'), str(self.path), str(HERE / "fixtures")],
                             capture_output=True, text=True, timeout=10)
        self.assertEqual(run.returncode, 2, run)
        self.assertEqual(run.stdout, '')
        self.assertIn('duplicate JSON member', run.stderr)

    def test_nested_duplicate_including_escaped_key(self):
        self.path.write_text(r'{"items":[{"id":"A","\u0069d":"B"}]}', encoding='utf-8')
        with self.assertRaisesRegex(ValueError, 'duplicate JSON member'):
            load_manifest(self.path)

    def test_non_json_constants(self):
        for constant in ('NaN', 'Infinity', '-Infinity'):
            with self.subTest(constant=constant):
                self.path.write_text('{"metadata":'+constant+'}', encoding='utf-8')
                with self.assertRaisesRegex(ValueError, 'non-JSON numeric constant'):
                    load_manifest(self.path)
