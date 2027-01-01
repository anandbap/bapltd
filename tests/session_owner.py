"""Register the running test process as the agent that owns a session id.

bapedge refuses a session id its caller names unless a live parent process has registered it. A real
agent does that at session start; a test that sets BAP_SESSION_ID has to do it itself.
"""
import hashlib
import json
import os
import re
from datetime import datetime, timezone


def _process_birth(pid):
    """The process start time, written the way bapedge's processBirth writes it."""
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.restype = wintypes.HANDLE
        handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())
        times = [wintypes.FILETIME() for _ in range(4)]
        try:
            if not kernel32.GetProcessTimes(wintypes.HANDLE(handle), *map(ctypes.byref, times)):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            kernel32.CloseHandle(wintypes.HANDLE(handle))
        return f"{times[0].dwHighDateTime:08x}{times[0].dwLowDateTime:08x}"
    with open("/proc/sys/kernel/random/boot_id") as f:
        boot = f.read().strip()
    with open(f"/proc/{pid}/stat") as f:
        return boot + ":" + f.read().rsplit(")", 1)[1].split()[19]


def claim_for(args, env=None):
    """Own the session a program is about to be launched with.

    args is a list or a shell command line: tests also reach bapedge through a shell or a shim.
    Returns the marker written, or None when the launch names no session.
    """
    line = args if isinstance(args, str) else " ".join(map(str, args))
    env = os.environ if env is None else env
    # --session-id on the command line wins over the environment.
    named = re.search(r"--session-id[ =]+\"?([\w.:-]+)", line)
    session = named.group(1) if named else env.get("BAP_SESSION_ID")
    state_dir = env.get("BAP_STATE_DIR")
    return own_session(session, state_dir) if session and state_dir else None


def record_empty_pin_baseline(state_dir):
    """Record that nothing is pinned yet, as enrolment does.

    An enrolled machine refuses every command without a pin manifest; a test or demo that writes
    its own credentials has to write this too.
    """
    os.makedirs(state_dir, exist_ok=True)
    manifest = {"version": 1, "updated_at": datetime.now(timezone.utc).isoformat(),
                "assets": {}, "empty_baseline": True}
    with open(os.path.join(state_dir, "pins.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f)


def own_session(session_id, state_dir):
    """Write the marker that makes this process the owner of session_id in state_dir."""
    pid = os.getpid()
    sessions = os.path.join(state_dir, "sessions")
    os.makedirs(sessions, exist_ok=True)
    name = f"pid-{pid}-{hashlib.sha256(session_id.encode()).hexdigest()[:16]}.json"
    marker = os.path.join(sessions, name)
    with open(marker, "w", encoding="utf-8") as f:
        json.dump({"session_id": session_id, "pid": pid, "app_id": "claude-code",
                   "process_birth": _process_birth(pid)}, f)
    return marker
