import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("generate", ROOT / "tools/generate.py")
GENERATOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GENERATOR)


class GeneratorTests(unittest.TestCase):
    def test_clean_rebuilds_are_identical(self):
        with tempfile.TemporaryDirectory() as one, tempfile.TemporaryDirectory() as two:
            files = [Path(one) / "_operations.py", Path(two) / "_operations.py"]
            for output in files:
                subprocess.run([sys.executable, ROOT / "tools/generate.py", output],
                               check=True, cwd=output.parent)
            self.assertEqual(files[0].read_bytes(), files[1].read_bytes())
            self.assertEqual(files[0].read_bytes(), (ROOT / "src/zsvirt_sandbox/_operations.py").read_bytes())

    def test_internal_and_unapproved_routes_are_rejected(self):
        source = ROOT / "contract"
        approvals = json.loads((source / "operations.json").read_text())
        for path in ("/zstack/v1/sandboxes", "/api/v1alpha1/sandboxes/admin"):
            with self.subTest(path=path):
                contract = json.loads((source / "sandbox.openapi.json").read_text())
                operation = contract["paths"][GENERATOR.TENANT]["get"].copy()
                operation["operationId"] = "internalOperation"
                contract["paths"][path] = {"get": operation}
                with self.assertRaises(ValueError):
                    GENERATOR.generate(contract, approvals)

    def test_template_writes_rejected_even_with_matching_approval(self):
        source = ROOT / "contract"
        approvals = json.loads((source / "operations.json").read_text())
        contract = json.loads((source / "sandbox.openapi.json").read_text())
        path = "/api/v1alpha1/template-builds"
        contract["paths"][path]["post"] = dict(contract["paths"][path]["get"], operationId="submitTemplate")
        approvals.append(["POST", path, "submitTemplate"])
        with self.assertRaisesRegex(ValueError, "read-only"):
            GENERATOR.generate(contract, approvals)
