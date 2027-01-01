import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

from deploypack.cli import collect, PackError

class DeployPackTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.root = self.base / "project"
        self.root.mkdir()
        self.write("index.html", "<h1>Hello</h1>")
        self.write("assets/a.txt", "content")
        self.write("package.json", '{"name":"demo"}')
        self.write("package-lock.json", "{}")

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, relative, value):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value, encoding="utf-8")
        return path

    def run_cli(self, *args, code=0, as_json=True):
        result = subprocess.run([sys.executable, "-m", "deploypack", *map(str,args), *(["--json"] if as_json else [])],
                                text=True, capture_output=True, cwd=self.base)
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        return json.loads(result.stdout) if as_json else result

    def test_scan_and_exclusions(self):
        for name in [".env",".env.local","node_modules/pkg/index.js",".git/config","dist/index.html","private.pem","previous.zip","debug.log"]:
            self.write(name,"do not include")
        r = self.run_cli("scan", self.root)
        self.assertEqual(r["files"],4)
        self.assertTrue(r["ok"])
        self.assertNotIn("do not include",json.dumps(r))
        self.assertGreaterEqual(sum(r["excluded"].values()),8)

    def test_pack_structure_and_crc(self):
        dest = self.base / "site.zip"
        r = self.run_cli("pack", self.root, "-o",dest)
        self.assertEqual(r["archive_bytes"],dest.stat().st_size)
        with zipfile.ZipFile(dest) as z:
            self.assertIsNone(z.testzip())
            self.assertEqual(z.namelist(), ["assets/a.txt","index.html","package-lock.json","package.json"])
            self.assertEqual(z.read("index.html"),b"<h1>Hello</h1>")
        self.assertTrue((self.root / "index.html").exists())

    def test_repeatable_zip(self):
        a,b = self.base/"a.zip",self.base/"b.zip"
        self.run_cli("pack",self.root,"-o",a)
        self.run_cli("pack",self.root,"-o",b)
        self.assertEqual(a.read_bytes(),b.read_bytes())

    def test_static_mode_supports_dist(self):
        self.write("dist/index.html", "built")
        self.write("dist/assets/app.js", "bundle")
        dest = self.base/"dist.zip"
        self.run_cli("pack",self.root/"dist","--mode","static","-o",dest)
        with zipfile.ZipFile(dest) as z:
            self.assertEqual(z.namelist(),["assets/app.js","index.html"])

    def test_custom_exclude(self):
        self.write("ignore.tmp","x")
        result = self.run_cli("scan",self.root,"--exclude","*.tmp")
        self.assertEqual(result["files"],4)
        self.assertEqual(result["excluded"]["custom"],1)

    def test_secret_fails_without_exposing_value(self):
        value = "-----BEGIN PRIVATE KEY-----\nDUMMY_TEST_MATERIAL\n-----END PRIVATE KEY-----"
        self.write("accidental.txt",value)
        result = self.run_cli("scan",self.root,code=2)
        self.assertEqual(result["possible_secret_files"],["accidental.txt"])
        self.assertNotIn("DUMMY_TEST_MATERIAL",json.dumps(result))
        dest = self.base/"blocked.zip"
        self.run_cli("pack",self.root,"-o",dest,code=2)
        self.assertFalse(dest.exists())

    def test_size_cap(self):
        dest = self.base/"cap.zip"
        result = self.run_cli("pack",self.root,"-o",dest,"--max-mb","0.00001",code=2)
        self.assertIn("exceeding",result["error"])
        self.assertFalse(dest.exists())

    def test_existing_output_preserved(self):
        dest = self.base/"existing.zip"
        dest.write_bytes(b"original")
        self.run_cli("pack",self.root,"-o",dest,code=2)
        self.assertEqual(dest.read_bytes(),b"original")

    def test_symlink_never_included(self):
        target = self.base/"outside.txt"
        target.write_bytes(b"outside")
        link = self.root/"linked.txt"
        try:
            link.symlink_to(target)
        except (OSError,NotImplementedError):
            self.skipTest("symlink creation not permitted")
        report = self.run_cli("scan",self.root)
        self.assertEqual(report["files"],4)
        self.assertEqual(report["excluded"]["symlinks or reparse points"],1)

    def test_nonportable_name(self):
        if os.name == "nt":
            self.skipTest("Windows already rejects reserved names")
        self.write("CON.txt","blocked")
        report = self.run_cli("scan",self.root,code=2)
        self.assertIn("Non-portable",report["error"])

    def test_case_collisions(self):
        a = self.write("A.txt","1")
        b = self.write("a.txt","2")
        if a.samefile(b):
            self.skipTest("Case-insensitive filesystem")
        result = self.run_cli("scan",self.root,code=2)
        self.assertIn("collision",result["error"])

    def test_empty_directory_rejected(self):
        empty = self.base/"empty"
        empty.mkdir()
        r = self.run_cli("scan",empty,code=2)
        self.assertFalse(r["ok"])
        dest=self.base/"empty.zip"
        self.run_cli("pack",empty,"-o",dest,code=2)
        self.assertFalse(dest.exists())

    def test_source_missing_lockfile_warning(self):
        (self.root/"package-lock.json").unlink()
        r=self.run_cli("scan",self.root)
        self.assertTrue(any("lockfile" in w for w in r["warnings"]))

    def test_invalid_max_size(self):
        result=self.run_cli("pack",self.root,"--max-mb","nan",code=2,as_json=False)
        self.assertIn("finite positive",result.stderr)

if __name__ == "__main__":
    unittest.main()
