"""The control plane, gateway and edge each carry a copy of the jose package (ADR-012), because
they are separate Go modules and the control-plane image builds only its own. The copies must not
drift: a grant one side signs must verify on the other."""
import hashlib
import os
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SOURCE = os.path.join(ROOT, "bap-controlplane", "pkg", "jose")
COPIES = [os.path.join(ROOT, "bap-gateway", "internal", "jose"), os.path.join(ROOT, "bap-edge", "internal", "jose")]


def digests(folder):
    out = {}
    for name in sorted(os.listdir(folder)):
        if name.endswith(".go"):
            with open(os.path.join(folder, name), "rb") as handle:
                # Line endings are a checkout setting (core.autocrlf), not a difference in the code.
                out[name] = hashlib.sha256(handle.read().replace(b"\r\n", b"\n")).hexdigest()
    return out


class TestJoseCopiesMatch(unittest.TestCase):
    def test_copies_are_identical(self):
        source = digests(SOURCE)
        self.assertIn("jose.go", source)
        for copy in COPIES:
            self.assertEqual(digests(copy), source, f"{copy} differs from {SOURCE}; copy the package again")


if __name__ == "__main__":
    unittest.main()
