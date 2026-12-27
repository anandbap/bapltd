# Try workstation identity and roles

About ten minutes. You need Go, Python and PowerShell 7, and nothing else running on port 18080.

## The idea in five lines

- The **control plane** is the server an admin manages.
- A **workstation** is enrolled once with a one-time code. That gives it its own ID.
- An **identity service** on the workstation tells the control plane which program is asking.
- A **role** is created by the admin first: its name, who may ask for it, and what it may do.
- A **program** asks for a role. The admin approves that exact code. Change the code and it must ask again.

## Step 1. Start the sandbox

In a normal PowerShell 7 window of yours (not an agent session), in the repository:

```powershell
cd C:\Users\User\pyprj\bapltd
```

```powershell
.\scripts\try_identity.ps1
```

What it does, in order:

1. **Builds** the control plane and `bapedge` inside the repository (`bap-controlplane\dist`, `bap-edge\dist`). Nothing is installed.
2. **Copies** both programs into `%USERPROFILE%\bap-try`, where they run. Your real BAP is left alone.
3. **Starts** the control plane.
4. **Enrolls** a new test workstation: it gets a one-time code and runs `register`. The printed **Agent ID** and **SPIFFE ID** are the new workstation's.
5. **Starts** the identity service.

If building fails (for example BAP refuses it), build the two programs yourself and run the
script with `-NoBuild`, which only copies them.

## Step 2. Open the admin page

Open <http://127.0.0.1:18080/agents> and paste the admin token the script printed. You can also
get there from the admin dashboard (<http://127.0.0.1:18080/dashboard/v3/>): click
**Roles & approvals** in the tabs, and you stay signed in.

## Step 3. Create the roles

In **1. Roles**:

Approval is always required: only an approved program gets an identity, and there is no switch. A
program's first launch is refused and files a request; approve it on this page, then launch it again.

1. Type `planner`, keep "Any workstation may ask" and "No parent needed", click **Create or update role**.
2. Type `builder`, choose **Only as a subagent of planner**, click again.

Under **Rules**, add what each may do: role `planner`, action `GET`, resource `/orders/*`, then the
same for `builder`. Click **Start blocking** at the top and confirm, so the rules are enforced.

## Step 4. Run an agent

In the same PowerShell window:

```powershell
.\scripts\try_identity.ps1 agent
```

This runs a tiny test program that asks for the role `planner`. At its `planner>` prompt:

| Type | It asks BAP | |
|---|---|---|
| `whoami` | "who am I?" | prints its own ID, `…/role/planner/session/…` |
| `grant` | "may I GET /orders/1001?" | prints a short-lived token, or why not |
| `ask` | "may an admin give me GET /orders-archive?" | files an access request, shown on the admin page |
| `child` | starts a `builder` subagent | the prompt becomes `builder>`; `quit` goes back |
| `quit` | | ends the agent, and its ID with it |

The first time, it says the program is not approved and does not start. That is correct: nobody
has approved it.

## Step 5. Approve, then watch it work

1. On the page, under **2. Requests**, `planner` is `pending`. Click **Approve**.
2. At the prompt: `quit`, then run the agent again. `whoami` and `grant` now work.
3. Type `child`. The builder is not approved yet, so it is not started. Approve `builder` on the page.
4. Type `child`, then `grant`. It works, with its own ID.

## Step 6. Try to break it

Keep the builder open for the first two.

| Try this | Expect |
|---|---|
| Click **Block** on `planner`, then `grant` at `builder>` | Refused: blocking a parent stops its children |
| `quit` to `planner>`, then `child` and `grant` | The new builder is not started. Click **Approve** on `planner` afterwards |
| **Delete** the `builder` role, then `child` and `grant` | The builder is refused, and its approval is gone too |
| Quit, run `.\scripts\try_identity.ps1 agent reviewer` | It is refused and appears under Requests; approving it offers to create the role |
| Quit, run `Add-Content $env:USERPROFILE\bap-try\agent.py "# changed"`, run the agent | Changed code: a new `pending` request |

Under **Agents**, **Kill** ends a running agent and everything it started.

## Stop

```powershell
.\scripts\try_identity.ps1 stop
```

Running the setup again starts from a clean sandbox.

## Automated checks

```powershell
go test -C bap-controlplane ./...
```

```powershell
python scripts/spiffe_envoy_demo.py
```

The second needs Docker or Podman and writes `demo-report.html`.

## Not built yet

- The admin page cannot issue enrollment codes; the script does that step.
- A role limits which workstations may ask, but the workstation itself has no role yet (ADR-016 step 4).
- Approvals last at most 30 days.
