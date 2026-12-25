#!/usr/bin/env python3
"""
BAP Unified CLI Entrypoint (bap command)
========================================
Main developer interface for BAP Zero-Trust AI Agent Governance.
"""

import sys
import os
import shutil
import subprocess

from . import __version__
from .install import main as install_main
from .launch import main as launch_main
from .doctor import main as doctor_main

USAGE = f"""BAP Zero-Trust Governance CLI (v{__version__})
Usage: bap <command> [options]

Commands:
  install [--debug] Run single-click user-mode onboarding installer (--debug installs review/watch/sts tools)
  uninstall     Cleanly remove BAP binaries, PATH entries, and agent hooks
  setup         Configure workspace governance & install native plugins for AI agents (--app=...)
  claude        Launch Claude Code CLI in active zero-trust sandbox (--sandbox for OS AppContainer/Seatbelt/bwrap isolation)
  codex         Launch OpenAI Codex CLI in active zero-trust sandbox (--sandbox for OS AppContainer/Seatbelt/bwrap isolation)
  login         Authenticate workstation session with corporate SSO (Google / GitHub / Entra / Okta)
  logout        Deregister workstation and clear authenticated corporate session
  launch        Start developer cockpit, verify hooks & monitor agents
  doctor        Run comprehensive pre-flight diagnostic health check
  status        Check health of local edge daemon and central control plane
  review        Review recent agent sessions, policy decisions, and performance
  trust <path>  Authorize cross-workspace path (--project, --session, or --global)
  permissions   List active cross-workspace path authorizations
  why <cmd>     Explain Cedar policy decision for a command
  daemon <cmd>  Manage background supervisor daemon (start, stop, status)
  exec <cmd>    Execute a shell command under Zero-Trust Cedar invariants
  run -- <agent> Launch an entire process through the native sandbox provider
  learn report  Show project-scoped effect metrics and recommendations as JSON
  learn profile Recommend an exact capability profile from observed sessions
  check <cmd>   Evaluate command against policy in decision-only mode
  recommend     Recommend a blocked, benign call to your administrator (--status shows decisions)
  pin <subcmd>  Manage cryptographic content pins (scan, list, verify)
  zsp [inbox]   Review pending approvals in your terminal (inbox --watch waits for new requests)
  version       Display current BAP version

Examples:
  bap install
  bap setup --app=claude-code
  bap setup --app=codex
  bap claude
  bap codex
  bap trust "../prod-cluster" --project
  bap permissions
  bap login
  bap doctor
  bap status
  bap exec "npm test"
"""

def get_platform_id() -> str:
    import platform
    machine = platform.machine().lower()
    is_arm = machine in ("arm64", "aarch64", "armv8b", "armv8l")
    if sys.platform == "win32":
        return "windows-arm64" if is_arm else "windows-amd64"
    elif sys.platform == "darwin":
        return "darwin-arm64" if is_arm else "darwin-amd64"
    else:
        return "linux-arm64" if is_arm else "linux-amd64"

def is_real_binary(path: str) -> bool:
    """Returns True if path is an actual compiled native executable, not a Python script shim."""
    if not path or not os.path.isfile(path):
        return False
    try:
        with open(path, "rb") as f:
            header = f.read(512)
        if not header:
            return False
        # If it has a python shebang or mentions python/bap shims, it is not a native binary
        if header.startswith(b"#!") and (b"python" in header or b"bap" in header):
            return False
        if b"bapedge_proxy" in header or b"bap.cli" in header:
            return False
        # Mach-O headers for macOS
        if sys.platform == "darwin":
            if len(header) >= 4:
                magic = header[:4]
                if magic in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"):
                    return True
        elif sys.platform.startswith("linux"):
            if header.startswith(b"\x7fELF"):
                return True
        elif sys.platform == "win32":
            if header.startswith(b"MZ"):
                return True
        # If not starting with script shebang, consider binary
        return not header.startswith(b"#!")
    except Exception:
        return False

def find_bapedge() -> str:
    ext = ".exe" if sys.platform == "win32" else ""
    binary_name = "bapedge" + ext
    home = os.path.expanduser("~")
    pkg_dir = os.path.dirname(os.path.abspath(__file__))
    plat_id = get_platform_id()

    # 1. Direct explicit environment override
    env_bin = os.environ.get("BAPEDGE_BIN")
    if env_bin and os.path.isfile(env_bin) and is_real_binary(env_bin):
        return os.path.abspath(env_bin)

    candidates = [
        # Package bundled binary (matches python package version exactly)
        os.path.join(pkg_dir, "bin", plat_id, binary_name),
        os.path.join(pkg_dir, "bin", plat_id.replace("arm64", "amd64"), binary_name),
        # Current workspace root binary
        os.path.abspath(binary_name),
        os.path.join(os.getcwd(), binary_name),
        # User directories
        os.path.join(home, "bin", binary_name),
        # Windows-only locations: skip when the variable is unset (macOS/Linux), otherwise
        # join("", "BAP", ...) yields a cwd-relative "BAP/bin/bapedge" that must not be trusted.
        os.path.join(os.environ["LOCALAPPDATA"], "BAP", "bin", binary_name) if os.environ.get("LOCALAPPDATA") else "",
        os.path.join(os.environ["APPDATA"], "BAP", "bin", binary_name) if os.environ.get("APPDATA") else "",
        os.path.expanduser(f"~/.local/bin/{binary_name}"),
        os.path.expanduser(f"~/.bap/bin/{binary_name}"),
    ]

    valid = []
    seen = set()
    for c in candidates:
        if c and os.path.isfile(c) and is_real_binary(c):
            abs_c = os.path.abspath(c)
            if abs_c.lower() not in seen:
                seen.add(abs_c.lower())
                valid.append(abs_c)

    if valid:
        # Sort by mtime descending (newest binary first) to prevent stale user profile copies
        # from shadowing newly compiled or packaged binaries
        try:
            valid.sort(key=lambda p: os.path.getmtime(p), reverse=True)
        except Exception:
            pass
        chosen = valid[0]
        if sys.platform != "win32":
            try:
                if not os.access(chosen, os.X_OK):
                    os.chmod(chosen, 0o755)
            except Exception:
                pass
        bin_dir = os.path.dirname(chosen)
        path_parts = os.environ.get("PATH", "").split(os.pathsep)
        if bin_dir and bin_dir not in path_parts:
            os.environ["PATH"] = bin_dir + os.pathsep + os.environ.get("PATH", "")
        return chosen

    # Search system PATH, skipping python script shims to avoid recursion
    curr_exe = os.path.abspath(sys.argv[0]) if sys.argv and sys.argv[0] else ""
    found = shutil.which(binary_name)
    if found:
        found_abs = os.path.abspath(found)
        if found_abs.lower() != curr_exe.lower() and is_real_binary(found_abs):
            if sys.platform != "win32":
                try:
                    if not os.access(found_abs, os.X_OK):
                        os.chmod(found_abs, 0o755)
                except Exception:
                    pass
            return found_abs

    # Fallback to package bundled binary if available
    pkg_bin = os.path.join(pkg_dir, "bin", plat_id, binary_name)
    if os.path.isfile(pkg_bin):
        if sys.platform != "win32":
            try:
                if not os.access(pkg_bin, os.X_OK):
                    os.chmod(pkg_bin, 0o755)
            except Exception:
                pass
        return pkg_bin

    return candidates[0]

def bapedge_proxy():
    """Direct proxy console_script entry point for 'bapedge'.
    Enables 'bapedge' to be immediately available on PATH right after 'pip install bap-ltd'
    via Python's Scripts directory.
    """
    bapedge = find_bapedge()
    if os.path.isfile(bapedge) and is_real_binary(bapedge):
        if sys.platform != "win32":
            try:
                if not os.access(bapedge, os.X_OK):
                    os.chmod(bapedge, 0o755)
            except Exception:
                pass
        sys.exit(subprocess.call([bapedge] + sys.argv[1:]))
    else:
        print("[!] bapedge binary not found in standard user paths (~/bin, %LOCALAPPDATA%\\BAP\\bin).")
        print("    Please run 'bap install' to download and set up the local BAP Edge engine.")
        sys.exit(1)

def _launcher_runs_here(path: str) -> bool:
    """True if a launcher script can execute on this OS.

    PowerShell / batch launchers are Windows-only; .sh launchers are for
    macOS / Linux / WSL. Picking the wrong flavour (e.g. powershell.exe on
    macOS) is what made `bap claude` fail on non-Windows hosts.
    """
    low = path.lower()
    if sys.platform == "win32":
        return low.endswith((".ps1", ".bat", ".cmd"))
    return low.endswith(".sh")

def _run_launcher_candidates(candidates, args):
    """Run the first launcher script that exists and is valid for this OS (never returns if one runs)."""
    for c in candidates:
        if not (os.path.isfile(c) and _launcher_runs_here(c)):
            continue
        low = c.lower()
        if low.endswith(".ps1"):
            ps = shutil.which("powershell.exe") or shutil.which("pwsh") or "powershell.exe"
            sys.exit(subprocess.call([ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", c] + args))
        elif low.endswith(".sh"):
            sys.exit(subprocess.call([shutil.which("bash") or "sh", c] + args))
        else:
            sys.exit(subprocess.call([c] + args))

def _find_agent_binary(*names):
    """Locate an agent CLI on PATH, then in install dirs a non-login shell may not have on PATH."""
    for n in names:
        found = shutil.which(n)
        if found:
            return found
    home = os.path.expanduser("~")
    extra = [
        "/opt/homebrew/bin",
        "/usr/local/bin",
        os.path.join(home, ".local", "bin"),
        os.path.join(home, ".claude", "local"),
        os.path.join(home, ".npm-global", "bin"),
        os.path.join(home, ".bun", "bin"),
        os.path.join(home, ".volta", "bin"),
    ]
    if sys.platform == "win32" and os.environ.get("APPDATA"):
        extra.append(os.path.join(os.environ["APPDATA"], "npm"))
    for d in extra:
        for n in names:
            p = os.path.join(d, n)
            if os.path.isfile(p) and os.access(p, os.X_OK):
                return p
    return None

def run_claude_fallback(args):
    cwd = os.getcwd()
    candidates = [
        os.path.join(cwd, "run_claude_bap.ps1"),
        os.path.join(cwd, "run_claude_bap.bat"),
        os.path.join(cwd, "bap", "launchers", "run_claude_bap.ps1"),
        os.path.join(cwd, "bap", "launchers", "run_claude_bap.bat"),
        os.path.join(cwd, "run_claude_bap.sh"),
        os.path.join(cwd, "bap", "launchers", "run_claude_bap.sh"),
    ]
    _run_launcher_candidates(candidates, args)
    claude = _find_agent_binary("claude", "claude.cmd")
    if not claude:
        print("[!] Claude Code CLI not found. Please install with 'npm install -g @anthropic-ai/claude-code'")
        sys.exit(1)
    env = os.environ.copy()
    env["LTD_SOURCE"] = "claude-code"
    plugin_dir = os.path.join(cwd, "plugins", "claude")
    claude_args = [claude]
    if os.path.isdir(plugin_dir) and not any(a.startswith("--plugin-dir") for a in args):
        claude_args.extend(["--plugin-dir", plugin_dir])
    claude_args.extend(args)
    sys.exit(subprocess.call(claude_args, env=env))

def run_codex_fallback(args):
    cwd = os.getcwd()
    candidates = [
        os.path.join(cwd, "run_codex_cli_bap.ps1"),
        os.path.join(cwd, "run_codex_cli_bap.bat"),
        os.path.join(cwd, "bap", "launchers", "run_codex_cli_bap.ps1"),
        os.path.join(cwd, "bap", "launchers", "run_codex_cli_bap.bat"),
        os.path.join(cwd, "run_codex_cli_bap.sh"),
        os.path.join(cwd, "bap", "launchers", "run_codex_cli_bap.sh"),
    ]
    _run_launcher_candidates(candidates, args)
    codex = _find_agent_binary("codex", "codex.cmd")
    if not codex:
        print("[!] OpenAI Codex CLI not found. Please install with 'npm install -g @openai/codex'")
        sys.exit(1)
    env = os.environ.copy()
    env["LTD_SOURCE"] = "codex"
    sys.exit(subprocess.call([codex] + args, env=env))

def run_antigravity_fallback(args):
    cwd = os.getcwd()
    candidates = [
        os.path.join(cwd, "run_antigravity_cli_bap.ps1"),
        os.path.join(cwd, "run_antigravity_cli_bap.bat"),
        os.path.join(cwd, "bap", "launchers", "run_antigravity_cli_bap.ps1"),
        os.path.join(cwd, "bap", "launchers", "run_antigravity_cli_bap.bat"),
        os.path.join(cwd, "run_antigravity_cli_bap.sh"),
        os.path.join(cwd, "bap", "launchers", "run_antigravity_cli_bap.sh"),
    ]
    _run_launcher_candidates(candidates, args)
    agy = _find_agent_binary("agy", "agy.cmd")
    if not agy:
        print("[!] Google Antigravity CLI ('agy') not found. Please install Antigravity CLI or run 'bap setup --app=antigravity'.")
        sys.exit(1)
    env = os.environ.copy()
    env["LTD_SOURCE"] = "antigravity"
    sys.exit(subprocess.call([agy] + args, env=env))

def run_review_fallback(args):
    cwd = os.getcwd()
    candidates = [
        os.path.join(cwd, "review_session.ps1"),
        os.path.join(cwd, "scripts", "review_session.ps1"),
        os.path.join(cwd, "review_session.bat"),
        os.path.join(cwd, "review_session.sh"),
        os.path.join(cwd, "scripts", "review_session.sh"),
    ]
    bapedge = find_bapedge()
    if bapedge and os.path.isfile(bapedge):
        bDir = os.path.dirname(bapedge)
        candidates.extend([
            os.path.join(bDir, "review_session.ps1"),
            os.path.join(bDir, "review_session.bat"),
            os.path.join(bDir, "review_session.sh"),
        ])
    if sys.platform == "win32":
        for c in candidates:
            if os.path.isfile(c) and c.endswith(".ps1"):
                sys.exit(subprocess.call(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", c] + args))
    else:
        for c in candidates:
            if os.path.isfile(c) and c.endswith(".sh"):
                sys.exit(subprocess.call(["bash", c] + args))
    print("[!] review_session script not found.\n    To install session review and debugging scripts, run: bap install --debug")
    sys.exit(1)

def main():
    if len(sys.argv) < 2:
        print(USAGE)
        sys.exit(0)

    cmd = sys.argv[1].lower()
    rest = sys.argv[2:]

    if cmd in ["-h", "--help", "help"]:
        print(USAGE)
        sys.exit(0)
    elif cmd in ["-v", "--version", "version"]:
        print(f"bap version {__version__}")
        sys.exit(0)
    elif cmd == "install":
        sys.argv = [sys.argv[0]] + rest
        install_main()
    elif cmd == "setup":
        bapedge = find_bapedge()
        if not os.path.isfile(bapedge):
            print(f"[!] bapedge binary not found. Please run 'bap install' first.")
            sys.exit(1)
        sub_cmd = [bapedge, "setup"] + rest
        sys.exit(subprocess.call(sub_cmd))
    elif cmd in ["claude", "claude-code"]:
        bapedge = find_bapedge()
        if os.path.isfile(bapedge):
            sys.exit(subprocess.call([bapedge, "claude"] + rest))
        else:
            run_claude_fallback(rest)
    elif cmd in ["codex", "openai-codex"]:
        bapedge = find_bapedge()
        if os.path.isfile(bapedge):
            sys.exit(subprocess.call([bapedge, "codex"] + rest))
        else:
            run_codex_fallback(rest)
    elif cmd in ["agy", "antigravity"]:
        bapedge = find_bapedge()
        if os.path.isfile(bapedge):
            sys.exit(subprocess.call([bapedge, "agy"] + rest))
        else:
            run_antigravity_fallback(rest)
    elif cmd in ["history", "mysessions"]:
        bapedge = find_bapedge()
        if os.path.isfile(bapedge):
            sys.exit(subprocess.call([bapedge, cmd] + rest))
        else:
            print(f"[!] bapedge binary not found. Please run 'bap install' first.")
            sys.exit(1)
    elif cmd in ["review", "sessions"]:
        bapedge = find_bapedge()
        if os.path.isfile(bapedge):
            sys.exit(subprocess.call([bapedge, "review"] + rest))
        else:
            run_review_fallback(rest)
    elif cmd in ["uninstall", "remove"]:
        sys.argv = [sys.argv[0], "--uninstall"] + rest
        install_main()
    elif cmd == "login":
        bapedge = find_bapedge()
        if not os.path.isfile(bapedge):
            print(f"[!] bapedge binary not found. Please run 'bap install' first.")
            sys.exit(1)
        sub_cmd = [bapedge, "login"] + rest
        sys.exit(subprocess.call(sub_cmd))
    elif cmd == "logout":
        bapedge = find_bapedge()
        rc = 0
        if os.path.isfile(bapedge):
            sub_cmd = [bapedge, "logout"] + rest
            rc = subprocess.call(sub_cmd)

        # Comprehensive credential cleanup across all candidate locations
        home = os.path.expanduser("~")
        candidates = [
            os.path.join(os.environ.get("BAP_STATE_DIR", ""), "credentials.json") if os.environ.get("BAP_STATE_DIR") else "",
            os.path.join(home, "bin", ".bapstate", "credentials.json"),
            os.path.join(home, ".bapstate", "credentials.json"),
            os.path.join(home, ".ltd", "credentials.json"),
            os.path.join(home, ".bap", "credentials.json"),
            os.path.join(os.getcwd(), ".bapstate", "credentials.json"),
            os.path.join(os.getcwd(), ".ltd", "credentials.json"),
            os.path.join(os.environ.get("LOCALAPPDATA", ""), "BAP", "credentials.json"),
            os.path.join(os.environ.get("APPDATA", ""), "BAP", "credentials.json"),
        ]
        for c in candidates:
            if c and os.path.exists(c):
                try:
                    os.remove(c)
                except Exception:
                    pass
        # Also clean session tokens
        for sdir in [
            os.path.join(os.environ.get("BAP_STATE_DIR", ""), "sessions") if os.environ.get("BAP_STATE_DIR") else "",
            os.path.join(home, "bin", ".bapstate", "sessions"),
            os.path.join(home, ".bapstate", "sessions"),
            os.path.join(home, ".ltd", "sessions"),
        ]:
            if sdir and os.path.isdir(sdir):
                try:
                    shutil.rmtree(sdir, ignore_errors=True)
                except Exception:
                    pass

        if not os.path.isfile(bapedge):
            print("[✓] Local session credentials removed. Workstation is logged out.")
        sys.exit(rc)
    elif cmd == "launch":
        bapedge = find_bapedge()
        if os.path.isfile(bapedge):
            rc = subprocess.call([bapedge, "ensure-enrolled"])
            if rc != 0:
                sys.exit(rc)
        sys.argv = [sys.argv[0]] + rest
        launch_main()
    elif cmd == "doctor":
        sys.argv = [sys.argv[0]] + rest
        doctor_main()
    elif cmd in ["exec", "run"]:
        bapedge = find_bapedge()
        if not os.path.isfile(bapedge):
            print(f"[!] bapedge binary not found. Please run 'bap install' first.")
            sys.exit(1)
        sub_cmd = [bapedge, cmd] + rest
        sys.exit(subprocess.call(sub_cmd))
    elif cmd == "daemon":
        bapedge = find_bapedge()
        if os.path.isfile(bapedge):
            sys.exit(subprocess.call([bapedge, "daemon"] + rest))
        else:
            print(f"[!] bapedge binary not found. Please run 'bap install' first.")
            sys.exit(1)
    elif cmd == "status":
        bapedge = find_bapedge()
        if os.path.isfile(bapedge):
            if rest and rest[0] == "daemon":
                sys.exit(subprocess.call([bapedge, "daemon", "status"] + rest[1:]))
            sys.exit(subprocess.call([bapedge, "status"] + rest))
        else:
            print(f"[!] bapedge binary not found. Please run 'bap install' first.")
            sys.exit(1)
    elif cmd == "pin":
        bapedge = find_bapedge()
        if os.path.isfile(bapedge):
            sys.exit(subprocess.call([bapedge, "pin"] + rest))
        else:
            print(f"[!] bapedge binary not found. Please run 'bap install' first.")
            sys.exit(1)
    else:
        # Default fallback to bapedge
        bapedge = find_bapedge()
        if os.path.isfile(bapedge):
            sys.exit(subprocess.call([bapedge, cmd] + rest))
        else:
            print(f"Unknown command: {cmd}\n")
            print(USAGE)
            sys.exit(1)

if __name__ == "__main__":
    main()
