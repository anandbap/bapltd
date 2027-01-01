import json
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import scorecard_demo  # noqa: E402

REQUIREMENTS = os.path.join(ROOT, "bap-controlplane", "internal", "assurance", "requirements.json")


def broken(rig):
    raise RuntimeError("no gateway")


class ScorecardDemo(unittest.TestCase):
    def test_every_runnable_check_is_scripted(self):
        with open(REQUIREMENTS, encoding="utf-8") as fh:
            runnable = {c["id"] for q in json.load(fh) for c in q["checks"] if not c.get("gap")}
        self.assertEqual(set(scorecard_demo.CHECKS), runnable)

    def test_a_check_that_raises_fails_and_the_next_still_runs(self):
        checks = {"a": broken, "b": lambda rig: (True, "fine", [])}
        with mock.patch.object(scorecard_demo, "CHECKS", checks):
            first, second = scorecard_demo.run_checks(None)
        self.assertEqual((first["check"], first["passed"]), ("a", False))
        self.assertIn("no gateway", first["detail"])
        self.assertEqual((second["check"], second["passed"]), ("b", True))


if __name__ == "__main__":
    unittest.main()
