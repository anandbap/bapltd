"""Inside an agent instance the SDK asks the identity service for a grant and never touches the
host credentials, so the workstation key can stay retired."""

import json
import os
import subprocess
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "python-agent"))

from bap_sdk import BAPSession
from bap_sdk.client import BAPPolicyViolation


def _session():
    s = BAPSession.__new__(BAPSession)
    s.bapedge_path = "bapedge"
    s.server_url = "http://127.0.0.1:1"
    s.session_id = "sess-x"
    return s


class InstanceGrantTest(unittest.TestCase):
    def test_uses_identity_service_when_inside_an_instance(self):
        done = subprocess.CompletedProcess([], 0, json.dumps({"grant": {"token": "tok.en.x"}}), "")
        with mock.patch.dict(os.environ, {"BAP_IDENTITY_ADDR": "127.0.0.1:1"}), \
                mock.patch("bap_sdk.client.subprocess.run", return_value=done) as run:
            tok = _session().acquire_grant(action="a.read", resource="/r", constraints={"max_uses": 3})
        self.assertEqual(tok, "tok.en.x")
        args = run.call_args[0][0]
        self.assertEqual(args[:3], ["bapedge", "identity", "grant"])
        self.assertIn("--max-uses", args)

    def test_needs_action_and_resource(self):
        with mock.patch.dict(os.environ, {"BAP_IDENTITY_ADDR": "127.0.0.1:1"}):
            with self.assertRaises(BAPPolicyViolation):
                _session().acquire_grant()

    def test_refusal_is_raised(self):
        bad = subprocess.CompletedProcess([], 1, "", "not in an instance")
        with mock.patch.dict(os.environ, {"BAP_IDENTITY_ADDR": "127.0.0.1:1"}), \
                mock.patch("bap_sdk.client.subprocess.run", return_value=bad):
            with self.assertRaises(BAPPolicyViolation):
                _session().acquire_grant(action="a", resource="/r")


if __name__ == "__main__":
    unittest.main()
