"""Commands that start the BAP server binaries shipped in this wheel."""
import os
import sys


def _run(name):
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bin", name)
    if not os.path.isfile(path):
        sys.exit(f"{name} is not in this installation of bap-ltd-server")
    if not os.access(path, os.X_OK):
        os.chmod(path, 0o755)
    os.execv(path, [name] + sys.argv[1:])


def controlplane():
    _run("bapcontrolplane")


def gateway():
    _run("bapgateway")


def loadtest():
    _run("bap-loadtest")
