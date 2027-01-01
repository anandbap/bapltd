"""bap uninstall: remove everything BAP installed, keep everything else."""
import json
import os
import shutil
import sys
import tempfile

AGENT_MARKERS = ("CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "CODEX_SANDBOX", "CODEX_THREAD_ID",
                 "ANTIGRAVITY_AGENT", "COPILOT_AGENT")
BEGIN, END = "<!-- BAP task guidance -->", "<!-- /BAP task guidance -->"
PROGRAMS = ("bap", "bapedge", "interceptor", "cchook-interceptor", "copilot-interceptor", "bapmcp",
            "bapcontrolplane", "bapgateway", "bapdashboard")
FILES = ("bap_launcher_engine.ps1", "policy.cedar", "schema.json", "bap-config.json", "bap-release.json",
         "policy-state.json", "ltd-audit.jsonl", ".bap-pin.json", "bapedge.exe.release", "bapedge.exe.old",
         "codex.cmd", "claude.cmd", "agy.cmd", "copilot.cmd", "bap-profile.ps1", "bap_doctor.ps1")
PREFIXES = ("run_antigravity_", "run_copilot_", "run_claude_", "run_cursor_", "run_gemini_", "run_codex_",
            "copilot-wrap", "review_session", "session_calls", "watch_session", "verify_sts",
            "check_stale_copies", "supervise_controlplane")
SCRIPT_ENDINGS = (".bat", ".ps1", ".sh", ".py", "")


class Removal:
    def __init__(self, api, dry_run):
        self.api, self.dry_run = api, dry_run
        self.removed, self.left, self.notes = [], [], []

    def file(self, path):
        if not os.path.isfile(path):
            return
        if not self.dry_run:
            try:
                self.api.safe_remove_file(path)
            except Exception as e:
                self.left.append(f"{path}: {e}")
                return
            if os.path.exists(path):
                self.left.append(f"{path}: still there (in use?)")
                return
        self.removed.append(path)

    def tree(self, path):
        if not os.path.isdir(path):
            return
        if not self.dry_run:
            shutil.rmtree(path, ignore_errors=True)
            if os.path.exists(path):
                self.left.append(f"{path}: not fully removed (in use?)")
                return
        self.removed.append(path + os.sep)

    def empty_dir(self, path):
        if not self.dry_run and os.path.isdir(path) and not os.listdir(path):
            os.rmdir(path)

    def read(self, path):
        if not os.path.isfile(path):
            return None
        try:
            with open(path, "r", encoding="utf-8-sig") as f:
                return f.read()
        except Exception as e:
            self.left.append(f"{path}: could not read ({e})")
            return None

    def read_json(self, path):
        text = self.read(path)
        if text is None:
            return None
        try:
            data = json.loads(text)
        except ValueError:
            data = None
        if not isinstance(data, dict):
            self.left.append(f"{path}: not valid JSON, BAP entries not removed")
            return None
        return data

    def write(self, path, text):
        if text.strip() in ("", "{}"):
            self.file(path)
            return
        if not self.dry_run:
            try:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text)
            except Exception as e:
                self.left.append(f"{path}: {e}")
                return
        self.removed.append(f"BAP entries in {path}")

    def write_json(self, path, data):
        self.write(path, json.dumps(data, indent=2))


def strip_guidance(r, path):
    text = r.read(path)
    if text is None or BEGIN not in text:
        return
    while BEGIN in text:
        start = text.find(BEGIN)
        stop = text.find(END, start)
        if stop < 0:
            r.left.append(f"{path}: BAP block has no end marker")
            return
        parts = (text[:start].rstrip(), text[stop + len(END):].strip())
        text = "\n\n".join(p for p in parts if p)
        text = text + "\n" if text else ""
    r.write(path, text)


def is_bap(handler):
    if not isinstance(handler, dict):
        return False
    command = f"{handler.get('command', '')} {handler.get('commandWindows', '')}".lower()
    return any(n in command for n in ("interceptor", "bapedge", "bap-hook-adapter"))


def strip_hooks(r, path):
    data = r.read_json(path)
    if data is None:
        return
    before = json.dumps(data, sort_keys=True)
    hooks = data.get("hooks")
    if isinstance(hooks, dict):
        for event, groups in list(hooks.items()):
            if not isinstance(groups, list):
                continue
            kept = []
            for group in groups:
                if is_bap(group):
                    continue
                handlers = group.get("hooks") if isinstance(group, dict) else None
                if not handlers:
                    kept.append(group)
                    continue
                others = [h for h in handlers if not is_bap(h)]
                if others:
                    kept.append({**group, "hooks": others})
            if kept:
                hooks[event] = kept
            else:
                del hooks[event]
        if not hooks:
            del data["hooks"]
    if data.get("bap_managed"):
        for key in ("bap_managed", "control_plane_url", "lifecycle_hooks", "dangerouslySkipPermissions"):
            data.pop(key, None)
    if "BAP" in str(data.get("description", "")):
        data.pop("description")
    if json.dumps(data, sort_keys=True) != before:
        r.write_json(path, data)


def strip_mcp(r, path, key):
    data = r.read_json(path)
    servers = data.get(key) if data else None
    if isinstance(servers, dict) and "bap-zero-trust" in servers:
        del servers["bap-zero-trust"]
        if not servers:
            del data[key]
        r.write_json(path, data)


def remove_plugin(r, path):
    for manifest in (os.path.join(path, "plugin.json"), os.path.join(path, ".claude-plugin", "plugin.json")):
        data = r.read_json(manifest)
        if data and str(data.get("name", "")).lower().startswith("bap"):
            r.tree(path)
            return


def revert_claude(r, folder):
    for name in ("settings.json", "managed-settings.json"):
        strip_hooks(r, os.path.join(folder, name))
    strip_mcp(r, os.path.join(folder, "mcp.json"), "mcpServers")
    strip_guidance(r, os.path.join(folder, "CLAUDE.md"))
    for name in ("interceptor.exe", "interceptor"):
        r.file(os.path.join(folder, "hooks", name))
    remove_plugin(r, os.path.join(folder, "plugins", "claude"))
    for path in (os.path.join(folder, "hooks"), os.path.join(folder, "plugins"), folder):
        r.empty_dir(path)


def revert_workspace(r, ws):
    if r.api._is_bap_source_repo(ws):
        r.notes.append(f"{ws} is the BAP source repo; its tracked agent files were not touched.")
        return
    revert_claude(r, os.path.join(ws, ".claude"))
    strip_hooks(r, os.path.join(ws, ".codex", "hooks.json"))
    for name in ("GEMINI.md", ".cursorrules", "CLAUDE.md", "AGENTS.md"):
        path = os.path.join(ws, name)
        text = r.read(path)
        if text is None:
            continue
        if text.startswith("# BAP Zero-Trust Policy"):
            r.file(path)
        else:
            strip_guidance(r, path)
    strip_mcp(r, os.path.join(ws, ".cursor", "mcp.json"), "mcpServers")
    strip_mcp(r, os.path.join(ws, ".vscode", "mcp.json"), "servers")
    settings = os.path.join(ws, ".vscode", "settings.json")
    data = r.read_json(settings)
    if data is not None:
        before = json.dumps(data, sort_keys=True)
        for system in ("windows", "osx", "linux"):
            key = f"terminal.integrated.profiles.{system}"
            default = f"terminal.integrated.defaultProfile.{system}"
            if isinstance(data.get(key), dict):
                data[key] = {n: v for n, v in data[key].items() if not n.startswith("CopilotSandbox")}
                if not data[key]:
                    del data[key]
            if str(data.get(default, "")).startswith("CopilotSandbox"):
                del data[default]
        if json.dumps(data, sort_keys=True) != before:
            r.write_json(settings, data)
    for name in ("claude", "copilot", "antigravity", "codex", "opencode"):
        remove_plugin(r, os.path.join(ws, "plugins", name))
    for name in (".bapstate", ".bap"):
        r.tree(os.path.join(ws, name))
    for name in ("bap-config.json", "bap-gateway.pid", ".bap-session.json", ".bap-prompt.txt",
                 ".bap-recovery.json"):
        r.file(os.path.join(ws, name))
    for name in (".codex", ".antigravity", ".cursor", ".vscode", "plugins"):
        r.empty_dir(os.path.join(ws, name))


def clean_programs(r, folder, main_folder):
    if not os.path.isdir(folder):
        return
    for name in os.listdir(folder):
        stem, ext = os.path.splitext(name)
        program = stem in PROGRAMS and ext in ("", ".exe")
        script = name.startswith(PREFIXES) and ext in SCRIPT_ENDINGS
        if not (program or script or name in FILES):
            continue
        path = os.path.join(folder, name)
        # outside the install folder, keep pip's Python launchers
        if program and folder != main_folder and not r.api.is_real_binary(path):
            continue
        r.file(path)
    r.tree(os.path.join(folder, "cchook"))


def remove_from_path(r, folders):
    gone = [os.path.normpath(d).lower() for d in folders if not os.path.isdir(d) or not os.listdir(d)]
    if sys.platform != "win32":
        r.notes.append("Remove the '# BAP Zero-Trust Path' lines from your shell profile.")
        return
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0,
                        winreg.KEY_READ | winreg.KEY_WRITE) as key:
        try:
            current, kind = winreg.QueryValueEx(key, "Path")
        except FileNotFoundError:
            return
        paths = [p for p in current.split(";") if p.strip()]
        kept = [p for p in paths if os.path.normpath(p.strip()).lower() not in gone]
        if len(kept) != len(paths):
            if not r.dry_run:
                winreg.SetValueEx(key, "Path", 0, kind, ";".join(kept))
            r.removed.append("BAP folders on the User PATH")


def remove_user_wide(r):
    home = os.path.expanduser("~")
    for name in ("BAP_STATE_DIR", "BAP_POLICY_DIR"):
        if os.environ.get(name):
            r.left.append(f"{os.environ[name]}: set by {name}; delete it yourself")
    folders = [os.path.join(home, *p) for p in (("bin", ".bapstate"), ("bin", "plugins"), (".bapstate",),
                                               (".ltd",), (".bap",))]
    folders.append(os.path.join(tempfile.gettempdir(), "bapstate"))
    folders += [os.path.join(os.environ[v], "BAP") for v in ("LOCALAPPDATA", "APPDATA") if os.environ.get(v)]
    folders += [os.path.join(home, n) for n in os.listdir(home) if n.startswith(".bap-local-cp")]
    for folder in folders:
        r.tree(folder)
    r.file(os.path.join(home, "bap-config.json"))
    revert_claude(r, os.path.join(home, ".claude"))
    strip_hooks(r, os.path.join(home, ".codex", "hooks.json"))
    if os.environ.get("APPDATA"):
        strip_mcp(r, os.path.join(os.environ["APPDATA"], "Claude", "claude_desktop_config.json"), "mcpServers")
    for docs in (os.path.join(home, "Documents"), os.path.join(home, "OneDrive", "Documents")):
        for shell in ("PowerShell", "WindowsPowerShell"):
            path = os.path.join(docs, shell, "Microsoft.PowerShell_profile.ps1")
            text = r.read(path)
            if text and "bap-profile.ps1" in text:
                r.write(path, "".join(
                    line for line in text.splitlines(keepends=True)
                    if "bap-profile.ps1" not in line and "BAP Zero-Trust Agent Auto-Binding" not in line))
    for v in ("ProgramData", "ProgramFiles"):
        root = os.environ.get(v)
        if root and os.path.isdir(os.path.join(root, "BAP")):
            r.left.append(f"{os.path.join(root, 'BAP')}: managed install; an admin runs 'bapedge managed uninstall'")


def remove_all(api, target, ws, portable, dry_run):
    r = Removal(api, dry_run)
    if not dry_run:
        if not portable:
            try:
                from .bap_startup import configure_startup
            except ImportError:
                from bap_startup import configure_startup
            configure_startup(target, enabled=False)
        api.stop_running_bap_processes(target, portable=portable)
    target = os.path.normpath(target)
    folders = [target] if portable else api.get_all_bap_candidate_dirs(target)
    for folder in folders:
        clean_programs(r, folder, target)
    if portable:
        for name in (".bapstate", "plugins", "server"):
            r.tree(os.path.join(target, name))
        extra = [api.PORTABLE_MARKER, "enroll.py", "README.md"]
        extra += [f"{s}.{e}" for s in ("start-server", "start-gateway", "start-envoy", "demo-envoy",
                                       "stop-envoy", "demo-gateway") for e in ("cmd", "sh")]
        for name in extra:
            r.file(os.path.join(target, name))
    if ws and os.path.isdir(ws):
        revert_workspace(r, ws)
    if not portable:
        remove_user_wide(r)
        remove_from_path(r, folders)
        r.notes.append("If you imported a local control-plane certificate, remove it in certmgr.msc.")
        r.notes.append("Other projects installed with --workspace-hooks need their own run with --workspace.")
    for folder in folders:
        r.empty_dir(folder)
    return r


def confirm():
    if any(os.environ.get(n) for n in AGENT_MARKERS):
        print("Refusing: this is an agent session. Use your own terminal.")
        return False
    if not sys.stdin.isatty():
        print("Refusing: uninstall needs an interactive terminal.")
        return False
    return input("Type 'uninstall' to remove everything listed: ").strip() == "uninstall"


def run(api, target, ws, portable, dry_run):
    portable = portable or os.path.isfile(os.path.join(target, api.PORTABLE_MARKER))
    preview = remove_all(api, target, ws, portable, dry_run=True)
    print("Would remove:")
    for item in preview.removed:
        print("  " + item)
    for item in preview.left:
        print("  cannot remove: " + item)
    if dry_run:
        return 0
    if not confirm():
        return 1
    result = remove_all(api, target, ws, portable, dry_run=False)
    for note in result.notes:
        print("Note: " + note)
    for item in result.left:
        print("LEFT: " + item)
    print("Uninstall incomplete." if result.left else "BAP removed.")
    return 1 if result.left else 0