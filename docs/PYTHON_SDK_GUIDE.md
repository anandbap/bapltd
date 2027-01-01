# BAP Python Agent SDK Guide

The BAP Python Agent SDK (`bap_sdk`) is a small client library for Python agents. It uses only the Python standard library. Commands you run through it are checked by `bapedge`.

The SDK is in beta.

---

## 1. Installation

Install it from a copy of the repository:

```bash
pip install ./python-agent
```

```python
from bap_sdk import BAPSession, BAPPolicyViolation
```

You also need `bapedge` on the machine.

---

## 2. Quick start: run a checked command

```python
from bap_sdk import BAPSession, BAPPolicyViolation

with BAPSession(app_id="financial-reconciler") as session:
    # Tell the control plane what the user asked for.
    session.set_prompt("Reconcile Q3 payments and audit ledger entries")

    # bapedge checks the command against policy before it runs.
    try:
        result = session.exec("git status")
        if result.is_allowed:
            print(result.stdout)
    except BAPPolicyViolation as refusal:
        print(f"Blocked: {refusal.reason}")
```

`exec` raises `BAPPolicyViolation` when policy refuses the command. Pass `raise_on_deny=False` to get the result instead. Then read `result.is_allowed` and `result.reason`.

---

## 3. Name a tool with a decorator

```python
@session.tool(name="ledger_status")
def ledger_status():
    return session.exec("git status")
```

The decorator only names the function. It does not check anything by itself. Only calls that go through `session.exec` are checked.

---

## 4. What to know

- `bapedge` makes the decision. The SDK does not evaluate policy itself.
- `start` and `set_prompt` do not stop your program when the control plane is down.
- `session.client()` returns an HTTP client. It asks for a grant for each call. It needs an agent instance started with `bapedge identity run`.
