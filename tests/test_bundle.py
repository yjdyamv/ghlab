import importlib.util
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("make_bundle", Path("scripts/make-bundle.py"))
mb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mb)


class WheelPickTest(unittest.TestCase):
    def test_keeps_matching_tag_and_any(self):
        wheels = [
            "jpype1-1.5.2-cp311-cp311-win_amd64.whl",
            "jpype1-1.5.2-cp312-cp312-win_amd64.whl",
            "pyghidra-3.2.0-py3-none-any.whl",
        ]
        got = mb.wheel_for("cp312", wheels)
        self.assertIn("jpype1-1.5.2-cp312-cp312-win_amd64.whl", got)
        self.assertIn("pyghidra-3.2.0-py3-none-any.whl", got)
        self.assertNotIn("jpype1-1.5.2-cp311-cp311-win_amd64.whl", got)

    def test_no_matching_tag_leaves_only_any(self):
        wheels = ["jpype1-1.5.2-cp311-cp311-win_amd64.whl"]
        self.assertEqual(mb.wheel_for("cp312", wheels), [])


class PlanTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ghidra = Path(self.tmp.name, "ghidra")
        dist = self.ghidra / "Ghidra" / "Features" / "PyGhidra" / "pypkg" / "dist"
        dist.mkdir(parents=True)
        (dist / "jpype1-1.5.2-cp312-cp312-win_amd64.whl").write_text("x")

    def test_plan_finds_the_bundle_and_blocks_nothing(self):
        dist = mb.ghidra_wheel_dir(self.ghidra)
        plan = mb.plan_bundle(Path(self.tmp.name, "out"), dist, "cp312")
        self.assertEqual(plan["problems"], [])
        self.assertEqual(plan["wheel_count"], 1)

    def test_plan_blocks_when_no_bundle(self):
        plan = mb.plan_bundle(Path(self.tmp.name, "out"), None, "cp312")
        self.assertTrue(plan["problems"])
        self.assertEqual(plan["wheel_count"], 0)


if __name__ == "__main__":
    unittest.main()
