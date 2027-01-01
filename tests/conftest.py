"""Pytest session setup shared by the whole suite.

Isolation: many tests launch the real bapedge / interceptor / control plane as subprocesses. By
default those read and write the developer's REAL BAP state (policy cache, the pinned control
plane signing key, enrollment credentials, the audit log). On an enrolled workstation that makes
a test run able to re-pin the machine to a throwaway control plane or rewrite its signed rules,
which locks the machine out (bapedge fails closed on rules that do not verify).

So the whole suite runs with its own temporary BAP_STATE_DIR. Set BAP_TEST_REAL_STATE=1 to opt
out deliberately (for example when debugging an installed client).

Enforcement mode is isolated the same way. A developer's machine may be in audit mode (it records
what it would refuse and lets the call through), which would make every "must be denied" test
fail. The suite runs in enforce mode; a test that wants audit mode sets BAP_ENFORCEMENT_MODE in
the environment it passes to its subprocess.
"""
import atexit
import os
import shutil
import socket
import subprocess
import tempfile
import urllib.parse

import pytest

from session_owner import claim_for

_ISOLATED_DIR = None
_MARKERS = []


@pytest.fixture(autouse=True, scope="module")
def _isolate_each_module():
    """Give every module its own state folder and put the environment back afterwards.

    A policy one module syncs would otherwise govern the next, and a module that removes
    BAP_STATE_DIR would send every later test to the real BAP state.
    """
    saved = dict(os.environ)
    state_dir = tempfile.mkdtemp(prefix="bap-pytest-module-") if _ISOLATED_DIR else None
    if state_dir:
        os.environ["BAP_STATE_DIR"] = state_dir
    yield
    os.environ.clear()
    os.environ.update(saved)
    if state_dir:
        shutil.rmtree(state_dir, ignore_errors=True)


@pytest.fixture(autouse=True)
def _forget_sessions_claimed_by_a_test():
    """A marker left behind could be picked up by a later call that names no session."""
    before = len(_MARKERS)
    yield
    for marker in _MARKERS[before:]:
        try:
            os.remove(marker)
        except OSError:
            pass
    del _MARKERS[before:]


def _own_sessions_of_launched_programs():
    """bapedge refuses a named session that no live parent registered, as a real agent does at start.

    The test process is the parent, so it registers the session named by anything it launches.
    A test of the refusal itself has to remove the marker, or launch without a state folder.
    """
    launch = subprocess.Popen.__init__

    def launch_owning_session(self, args, *rest, **kwargs):
        marker = claim_for(args, kwargs.get("env"))
        if marker:
            _MARKERS.append(marker)
        launch(self, args, *rest, **kwargs)

    subprocess.Popen.__init__ = launch_owning_session


def listening(url):
    """True if something accepts connections at url; tests that need a running server skip otherwise."""
    target = urllib.parse.urlsplit(url)
    try:
        with socket.create_connection((target.hostname, target.port or (443 if target.scheme == "https" else 80)), 1):
            return True
    except OSError:
        return False

if os.environ.get("BAP_TEST_REAL_STATE") != "1":
    _ISOLATED_DIR = tempfile.mkdtemp(prefix="bap-pytest-state-")
    os.environ["BAP_STATE_DIR"] = _ISOLATED_DIR
    # Never inherit an explicit policy/credential location pointing at a real install.
    os.environ.pop("BAP_POLICY_DIR", None)
    os.environ.pop("BAP_CREDENTIALS", None)
    os.environ["BAP_GLOBAL_PERMISSIONS"] = os.path.join(_ISOLATED_DIR, "global_permissions.json")
    os.environ["BAP_CONTROL_PLANE_URL"] = "http://127.0.0.1:1"
    os.environ["BAP_ENFORCEMENT_MODE"] = "enforce"
    # The control plane starts in production mode, which needs a policy file and stable signing
    # secrets. Tests of the production checks set BAP_MODE or --mode themselves.
    os.environ.setdefault("BAP_MODE", "dev")
    _own_sessions_of_launched_programs()
    atexit.register(lambda: shutil.rmtree(_ISOLATED_DIR, ignore_errors=True))


def pytest_collection_modifyitems(config, items):
    """Point tests at freshly built binaries when BAP_TEST_BIN_DIR names a folder holding them.

    Most modules hard-code dist/windows-amd64 or the repository root, where a build can be older
    than the source under test.
    """
    bin_dir = os.environ.get("BAP_TEST_BIN_DIR")
    if not bin_dir:
        return
    for module in {item.module for item in items if getattr(item, "module", None)}:
        for name, value in list(vars(module).items()):
            if not name.isupper() or not isinstance(value, str) or not value.endswith(".exe"):
                continue
            built = os.path.join(os.path.abspath(bin_dir), os.path.basename(value))
            if os.path.exists(built):
                setattr(module, name, built)


def pytest_report_header(config):
    if _ISOLATED_DIR:
        return f"bap state isolation: BAP_STATE_DIR={_ISOLATED_DIR}"
    return "bap state isolation: DISABLED (BAP_TEST_REAL_STATE=1) - tests may modify the real BAP state"
