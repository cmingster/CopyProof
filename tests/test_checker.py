import copy
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from checker import validate, matched_groups

HERE=Path(__file__).resolve().parents[1]
M=json.loads((HERE/'manifest.example.json').read_text())
class CopyTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)/"fixtures"
        shutil.copytree(HERE/"fixtures",self.root)
        self.m=copy.deepcopy(M)
    def tearDown(self):
        self.tmp.cleanup()
    def test_correct_pair(self):
        r=validate(self.m,self.root)
        self.assertEqual(set(r["captures"][0]["checks"].values()),{"PASS"})
    def test_corruption_and_insufficient_groups(self):
        r=validate(self.m,self.root)
        self.assertEqual(r["captures"][1]["checks"],{"CP-PAIR":"PASS","CP-BYTES":"FAIL","CP-COPIES":"FAIL"})
        self.assertEqual(r["captures"][1]["assets"][0]["verified_groups"],["primary"])
    def test_missing_role(self):
        self.assertEqual(validate(self.m,self.root)["captures"][2]["checks"]["CP-PAIR"],"FAIL")
    def test_missing_file(self):
        (self.root/"backup/C01-raw.bin").unlink()
        r=validate(self.m,self.root)["captures"][0]
        self.assertEqual(r["checks"]["CP-BYTES"],"FAIL")
        self.assertEqual(r["checks"]["CP-COPIES"],"FAIL")
    def test_hardlink_does_not_count_twice(self):
        p=self.root/"backup/C01-raw.bin"
        p.unlink();os.link(self.root/"primary/C01-raw.bin",p)
        r=validate(self.m,self.root)["captures"][0]
        self.assertEqual(r["checks"]["CP-BYTES"],"PASS")
        self.assertEqual(r["checks"]["CP-COPIES"],"FAIL")
    def test_hardlink_reassignment(self):
        # A genuine second primary copy permits the first inode to be
        # assigned to backup instead; a greedy count falsely fails this.
        p=self.root/"backup/C01-raw.bin"
        p.unlink();os.link(self.root/"primary/C01-raw.bin",p)
        shutil.copyfile(self.root/"primary/C01-raw.bin",self.root/"primary/additional.bin")
        self.m["captures"][0]["assets"][0]["copies"].append({"group":"primary","file":"additional.bin"})
        r=validate(self.m,self.root)["captures"][0]
        self.assertEqual(r["checks"]["CP-COPIES"],"PASS")
        self.assertEqual(r["assets"][0]["verified_groups"],["backup","primary"])
    def test_symlink_refused(self):
        p=self.root/"backup/C01-raw.bin"
        p.unlink();p.symlink_to(self.root/"primary/C01-raw.bin")
        r=validate(self.m,self.root)["captures"][0]
        self.assertEqual(r["checks"]["CP-BYTES"],"FAIL")
        self.assertEqual(r["assets"][0]["copies"][1]["status"],"symlink refused")
    def test_matching_exhaustive_small_graphs(self):
        import itertools
        groups = ["a","b","c"]
        ids = [(0,i) for i in range(3)]
        for mask in range(1<<9):
            edges = {g:{inode for j,inode in enumerate(ids) if mask & (1 << (3*i+j))}
                     for i,g in enumerate(groups)}
            brute = max(sum(x is not None for x in choice)
                        for choice in itertools.product([None]+ids, repeat=3)
                        if all(x is None or x in edges[g] for g,x in zip(groups,choice))
                        and len({x for x in choice if x is not None}) == sum(x is not None for x in choice))
            self.assertEqual(len(matched_groups(edges)),brute,edges)
    def test_traversal_refused(self):
        self.m["captures"][0]["assets"][0]["copies"][0]["file"]="../outside"
        with self.assertRaises(ValueError):
            validate(self.m,self.root)
    def test_duplicate_path_refused(self):
        c=self.m["captures"][0]["assets"][0]["copies"]
        c.append(copy.copy(c[0]))
        with self.assertRaises(ValueError):
            validate(self.m,self.root)
    def test_same_size_wrong_digest(self):
        p=self.root/"backup/C01-raw.bin"
        b=p.read_bytes()
        p.write_bytes(bytes([b[0]^1])+b[1:])
        self.assertEqual(validate(self.m,self.root)["captures"][0]["checks"]["CP-BYTES"],"FAIL")
    def test_distinct_paths_same_group(self):
        copies=self.m["captures"][0]["assets"][0]["copies"]
        copies[1]={"group":"primary","file":"duplicate.bin"}
        shutil.copyfile(self.root/"primary/C01-raw.bin",self.root/"primary/duplicate.bin")
        self.assertEqual(validate(self.m,self.root)["captures"][0]["checks"]["CP-COPIES"],"FAIL")

if __name__=="__main__":
    unittest.main()
