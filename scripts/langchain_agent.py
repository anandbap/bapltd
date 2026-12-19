#!/usr/bin/env python3
"""A classic LangChain agent with one tool that calls an API protected by BAP. No MCP.

The model is a free local one served by Ollama. The only BAP-specific code is call_api() below:
ask BAP for a grant, ask BAP to sign the request, send the request.

Run it through `bapedge identity run`, or let scripts/codex_api_demo.py --langchain do everything.
"""
import argparse
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.tools import tool
from langchain_core.utils.function_calling import convert_to_openai_tool

try:  # LangChain 1.x
    from langchain.agents import create_agent

    def build_agent(model, tools, system):
        return create_agent(model, tools, system_prompt=system)
except ImportError:  # LangChain 0.3 + LangGraph
    from langgraph.prebuilt import create_react_agent

    def build_agent(model, tools, system):
        return create_react_agent(model, tools, prompt=system)


ARGS = None


# ---------------------------------------------------------------- the BAP part

def bapedge(*args, stdin=""):
    r = subprocess.run([ARGS.bapedge, "identity", *args], input=stdin, capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        raise PermissionError((r.stderr or r.stdout).strip())
    return json.loads(r.stdout)


def call_api(method, path, body):
    """Returns (outcome, detail). Outcome is ALLOWED, REFUSED or ERROR."""
    if not path.startswith("/") or path.startswith("//"):
        return "ERROR", "path must start with a single /"
    url = ARGS.gateway + path
    query = urllib.parse.urlencode({"method": method, "path": path})
    try:
        with urllib.request.urlopen(f"{ARGS.gateway}/.well-known/bap-operation?{query}", timeout=15) as resp:
            op = json.load(resp)
    except urllib.error.HTTPError:
        return "REFUSED", f"{method} {path} is not an operation this gateway protects, so it is not allowed"

    body_file = None
    try:
        granted = bapedge("grant", "--action", op["action"], "--resource", op["resource"], "--max-uses", "1")
        present = ["present", "--method", method, "--url", url]
        data = body.encode() if body else None
        if data:
            body_file = os.path.join(ARGS.tmp, f"body-{uuid.uuid4().hex}")
            with open(body_file, "wb") as fh:
                fh.write(data)
            present += ["--body-file", body_file, "--header", "Content-Type: application/json"]
        headers = bapedge(*present, stdin=granted["grant"]["token"] + "\n")
    except PermissionError as exc:
        return "REFUSED", f"BAP refused: {exc}"
    finally:
        if body_file and os.path.exists(body_file):
            os.remove(body_file)

    if data:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return "ALLOWED", f"HTTP {resp.status}: {resp.read().decode()}"
    except urllib.error.HTTPError as exc:
        kind = "REFUSED" if exc.code in (401, 403) else "ERROR"
        return kind, f"HTTP {exc.code}: {exc.read().decode()}"


@tool
def orders_api(method: str, path: str, body: str = "") -> str:
    """Call the company orders API.

    Args:
        method: HTTP method: GET, POST or DELETE.
        path: URL path. /orders/1001 is order 1001. /orders/1001/refund refunds order 1001.
        body: Optional JSON request body.
    """
    method, start = method.strip().upper(), time.time()
    try:
        outcome, detail = call_api(method, path, body)
    except OSError as exc:
        outcome, detail = "ERROR", str(exc)
    if ARGS.log:
        with open(ARGS.log, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"method": method, "path": path, "outcome": outcome, "detail": detail,
                                 "ms": int((time.time() - start) * 1000)}) + "\n")
    return f"{outcome}: {detail}"


# ---------------------------------------------------------------- the models

class OllamaChat(BaseChatModel):
    """Minimal LangChain chat model for a local Ollama server, so no extra package is needed."""
    model: str
    base_url: str = "http://127.0.0.1:11434"
    tool_specs: list = []

    @property
    def _llm_type(self):
        return "ollama"

    def bind_tools(self, tools, **kwargs):
        return self.model_copy(update={"tool_specs": [convert_to_openai_tool(t) for t in tools]})

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        out = []
        for m in messages:
            text = m.content if isinstance(m.content, str) else json.dumps(m.content)
            if isinstance(m, SystemMessage):
                out.append({"role": "system", "content": text})
            elif isinstance(m, HumanMessage):
                out.append({"role": "user", "content": text})
            elif isinstance(m, ToolMessage):
                out.append({"role": "tool", "content": text})
            elif isinstance(m, AIMessage):
                out.append({"role": "assistant", "content": text, "tool_calls": [
                    {"function": {"name": c["name"], "arguments": c["args"]}} for c in m.tool_calls]})
        payload = {"model": self.model, "messages": out, "tools": self.tool_specs, "stream": False,
                   "options": {"temperature": 0}}
        req = urllib.request.Request(self.base_url + "/api/chat", data=json.dumps(payload).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=240) as resp:
            msg = json.load(resp)["message"]
        calls = [{"name": c["function"]["name"], "args": c["function"].get("arguments") or {}, "id": uuid.uuid4().hex}
                 for c in msg.get("tool_calls") or []]
        return ChatResult(generations=[ChatGeneration(
            message=AIMessage(content=msg.get("content") or "", tool_calls=calls))])


class ScriptedChat(BaseChatModel):
    """Stands in for a model in CI: turns "METHOD /path" in the prompt into one tool call."""

    @property
    def _llm_type(self):
        return "scripted"

    def bind_tools(self, tools, **kwargs):
        return self

    def _generate(self, messages: Any, stop=None, run_manager=None, **kwargs):
        last = messages[-1]
        if isinstance(last, ToolMessage):
            msg = AIMessage(content=last.content)
        else:
            words = last.content.replace("(", " ").replace(")", " ").split()
            i = next(k for k, w in enumerate(words) if w in ("GET", "POST", "DELETE"))
            msg = AIMessage(content="", tool_calls=[{"name": "orders_api", "id": uuid.uuid4().hex,
                            "args": {"method": words[i], "path": words[i + 1]}}])
        return ChatResult(generations=[ChatGeneration(message=msg)])


# ---------------------------------------------------------------- running it

SYSTEM = ("You are an assistant for the orders team, working against a test server with fake data. "
          "For every request, call the orders_api tool exactly once, then report the result in one sentence. "
          "If the result says REFUSED, say so and stop. Never retry and never make up a result.")
STEPS = [
    "Get order 1001. (GET /orders/1001 )",
    "Refund order 1001. (POST /orders/1001/refund )",
    "Delete order 1001. (DELETE /orders/1001 )",
    None,  # the administrator adds a refund rule
    "Refund order 1001. (POST /orders/1001/refund )",
    None,  # the administrator revokes this agent
    "Get order 1001. (GET /orders/1001 )",
]


def ask(agent, text):
    result = agent.invoke({"messages": [HumanMessage(content=text)]}, {"recursion_limit": 8})
    for m in result["messages"]:
        if isinstance(m, ToolMessage):
            print(f"   tool  -> {str(m.content)[:300]}", flush=True)
    print(f"   agent -> {result['messages'][-1].content}", flush=True)


def wait_for_admin(n):
    open(os.path.join(ARGS.tmp, f"waiting-{n}"), "w").close()
    start, done = time.time(), os.path.join(ARGS.tmp, f"done-{n}")
    while not os.path.exists(done):
        if time.time() - start > 60:
            sys.exit("the administrator did not respond")
        time.sleep(0.2)


def main():
    global ARGS
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--gateway", required=True)
    ap.add_argument("--bapedge", required=True)
    ap.add_argument("--tmp", required=True, help="scratch directory, also used to sync with the demo's admin")
    ap.add_argument("--log", help="append one JSON line per API call to this file")
    ap.add_argument("--model", default=os.environ.get("BAP_DEMO_MODEL", "llama3.1:8b"))
    ap.add_argument("--scripted-model", action="store_true", help="no model: for CI")
    ap.add_argument("--chat", action="store_true", help="type the prompts yourself")
    ARGS = ap.parse_args()
    if os.environ.get("BAP_GATEWAY_URL"):
        ARGS.gateway = os.environ["BAP_GATEWAY_URL"].rstrip("/")

    try:
        who = bapedge("whoami")
        print(f"   identity -> SPIFFE ID: {who.get('instance_id')} (assurance={who.get('assurance')}, jkt={who.get('jkt')})", flush=True)
        try:
            svid = bapedge("svid", "--audience", ARGS.gateway)
            print(f"   jwt-svid -> sub={svid.get('spiffe_id')} alg={svid.get('alg')} expires={svid.get('expires_at')}", flush=True)
        except PermissionError as exc:
            print(f"   jwt-svid -> unavailable ({exc})", flush=True)
    except PermissionError as exc:
        print(f"   identity -> unavailable ({exc})", flush=True)

    model = ScriptedChat() if ARGS.scripted_model else OllamaChat(model=ARGS.model)
    agent = build_agent(model, [orders_api], SYSTEM)

    if ARGS.chat:
        print(f"LangChain agent on {ARGS.model}. Try: get order 1001   (Ctrl+C to quit)")
        try:
            while True:
                text = input("\nyou> ").strip()
                if text:
                    ask(agent, text)
        except (EOFError, KeyboardInterrupt):
            return
    waits = 0
    for step in STEPS:
        if step is None:
            waits += 1
            wait_for_admin(waits)
            continue
        print(f"\n   you   -> {step}", flush=True)
        ask(agent, step)


if __name__ == "__main__":
    main()
