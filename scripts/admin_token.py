"""Where a local control plane keeps its admin token: the service's private folder, never the repo."""
import os
import sys


def private_dir():
    """The same folder as Go's os.UserConfigDir()/bap/controlplane/private."""
    if sys.platform == "win32":
        root = os.environ.get("APPDATA", "")
    elif sys.platform == "darwin":
        root = os.path.expanduser("~/Library/Application Support")
    else:
        root = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return os.path.join(root, "bap", "controlplane", "private")


def read_admin_token():
    """BAP_ADMIN_TOKEN, else the token the local control plane saved, else an empty string."""
    if os.environ.get("BAP_ADMIN_TOKEN"):
        return os.environ["BAP_ADMIN_TOKEN"]
    try:
        with open(os.path.join(private_dir(), ".bap-admin-token"), encoding="utf-8") as stream:
            return stream.read().strip()
    except OSError:
        return ""
