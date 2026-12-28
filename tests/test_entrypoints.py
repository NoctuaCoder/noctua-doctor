import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from noctua_doctor import __version__

ROOT = Path(__file__).resolve().parents[1]

class EntrypointTests(unittest.TestCase):
    def run_app(self, *args, cwd=ROOT):
        return subprocess.run([sys.executable, "-B", *map(str, args)], cwd=cwd,
                              capture_output=True, text=True, timeout=10)

    def test_module_version(self):
        cp = self.run_app("-m", "noctua_doctor", "--version")
        self.assertEqual((cp.returncode, cp.stdout.strip(), cp.stderr), (0, __version__, ""))

    def test_compatibility_launcher(self):
        cp = self.run_app(ROOT / "noctua_doctor.py", "--version")
        self.assertEqual((cp.returncode, cp.stdout.strip(), cp.stderr), (0, __version__, ""))

    def test_broken_sample_exit_and_redaction(self):
        cp = self.run_app("-m", "noctua_doctor", ROOT / "examples" / "demo.json", "--json")
        self.assertEqual(cp.returncode, 1)
        self.assertEqual(cp.stderr, "")
        self.assertGreater(json.loads(cp.stdout)["summary"]["error"], 0)
        self.assertNotIn("FICTITIOUS_DEMO", cp.stdout)

    def test_zipapp_offline_build_and_execution_from_other_directory(self):
        from scripts.build_zipapp import build
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "doctor.pyz"
            build(path)
            cp = self.run_app(path, "--version", cwd=tmp)
            self.assertEqual((cp.returncode, cp.stdout.strip(), cp.stderr), (0, __version__, ""))
            cp = self.run_app(path, ROOT / "examples" / "demo.json", "--json", cwd=tmp)
            self.assertEqual(cp.returncode, 1)
            self.assertEqual(json.loads(cp.stdout)["version"], __version__)
            self.assertNotIn("FICTITIOUS_DEMO", cp.stdout)

    def test_synthetic_demo(self):
        cp = self.run_app(ROOT / "scripts" / "demo.py")
        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertIn("MCP_INITIALIZED", cp.stdout)
        self.assertIn("MCP_INCONCLUSIVE", cp.stdout)
        self.assertIn("private strings omitted", cp.stdout)
