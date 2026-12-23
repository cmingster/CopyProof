import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from verify_pack import QUERIES

HERE = Path(__file__).resolve().parents[1]
CHECKOUT = os.environ.get("KNOLO_CHECKOUT")
EVIDENCE = HERE / "evidence"

@unittest.skipUnless(CHECKOUT, "set KNOLO_CHECKOUT for real local replay integration")
class ReplayTests(unittest.TestCase):
    def run_report(self, evidence):
        cmd = [sys.executable, str(HERE/"demo_report.py"), CHECKOUT, str(evidence), str(HERE/"manifest.example.json")]
        if (HERE/"fixtures").exists():
            cmd.append(str(HERE/"fixtures"))
        return subprocess.run(cmd, capture_output=True, text=True, timeout=60, cwd=HERE)
    def test_real_receipts_bound(self):
        r=self.run_report(EVIDENCE)
        self.assertEqual(r.returncode,0,r.stderr)
        report=json.loads(r.stdout)
        self.assertEqual(set(report["rule_receipts"]),set(QUERIES))
        for rule,binding in report["rule_receipts"].items():
            self.assertEqual(binding["receipt"],rule+".receipt.json")
            self.assertEqual(binding["citation"]["version"],"knolo-verified-answer-v1")
            self.assertEqual(binding["citation"]["pack"]["byteSha256"],hashlib.sha256((EVIDENCE/"pack/files.v5").read_bytes()).hexdigest())
        if (HERE/"fixtures").exists():
            # CP-PAIR has two valid MCP retrieval hits; expected rule is top
            # while the independent raw V5 order differs.
            receipt=json.loads((EVIDENCE/"CP-PAIR.receipt.json").read_text())["receipt"]
            self.assertEqual(receipt["hitCount"],2)
            self.assertEqual(receipt["returned"][0]["objectId"],report["rule_receipts"]["CP-PAIR"]["rule_object_id"])
    def test_swap_intact_receipts_and_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp)/"evidence";shutil.copytree(EVIDENCE,d)
            a,b=list(QUERIES)[:2]
            pa,pb=d/(a+".receipt.json"),d/(b+".receipt.json")
            va,vb=pa.read_bytes(),pb.read_bytes();pa.write_bytes(vb);pb.write_bytes(va)
            summary=json.loads((d/"summary.json").read_text())
            summary["queries"][a],summary["queries"][b] = summary["queries"][b],summary["queries"][a]
            (d/"summary.json").write_text(json.dumps(summary))
            r=self.run_report(d)
            self.assertNotEqual(r.returncode,0)
            self.assertEqual(r.stdout,"")
    def test_tamper_pack_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp)/"evidence";shutil.copytree(EVIDENCE,d)
            p=d/"pack/files.v5";b=p.read_bytes()
            p.write_bytes(b[:50]+bytes([b[50]^1])+b[51:])
            r=self.run_report(d)
            self.assertNotEqual(r.returncode,0)
            self.assertIn("image digest",r.stderr)
            self.assertEqual(r.stdout,"")

if __name__=="__main__":
    unittest.main()
