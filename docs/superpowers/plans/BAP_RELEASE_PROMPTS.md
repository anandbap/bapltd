# Prompts to build Releases 1 to 3

Open Claude Code in `C:\Users\localuser\ws\bapltd` on a new branch. Use a **new session for each task**. Change only the first line of each prompt.

Start with Task 1.1. Task 1.2 (the licence) waits for your ownership letter, so you can go on to 1.3.

| Release | Plan | Tasks |
|---|---|---|
| 1 | `docs/superpowers/plans/2027-01-01-release-1-one-product.md` | 1.1 to 1.14 |
| 2 | `docs/superpowers/plans/2027-01-01-release-2-all-14-covered.md` | 2.1 to 2.13 |
| 3 | `docs/superpowers/plans/2027-01-01-release-3-ready-to-hand-over.md` | 3.1 to 3.7 |

## Prompt 1: Build one task

```
TASK: 1.1

Build this one task from the plan in docs/superpowers/plans/ whose name starts with
2027-01-01-release- and whose number matches the first digit of the task.

Read CLAUDE.md, then the plan's Global Constraints, Review Focus and this task only. Read the code
the task names before you change it. The plan was written against commit 6d7df1f4. If the code has
moved on, follow the code, keep the goal of the task, and tell me what differs.

Rules:
- Follow CLAUDE.md. Do not run git add, commit or push, interpreters, go run, scripts, installs or
  network calls. Hand those to me.
- Do not open .env files, keys or tokens. Do not change CLAUDE.md, AGENTS.md, GEMINI.md,
  policy.cedar or .bap/pins.json.
- Write the tests first. Cover each Review Focus line that names this task.
- Build only this task. Do not use subagents.
- Use short, plain sentences in every screen text, doc and message.
- If a step needs a choice from me, ask one question and wait.

At the end give me one numbered list: each PowerShell command in order, what it affects, and the
result to expect. End with the git add and git commit commands. Do not say "done" until I paste
output that shows the tests pass.
```

## Prompt 2: Check the task in a new session

```
TASK: 1.1

Another session built this task. Check it. Do not trust its summary.

Read the task in the plan under docs/superpowers/plans/2027-01-01-release-*.md, then the changes in
the working tree. Follow CLAUDE.md. Do not use subagents.

Answer these in order:
1. Is every step and every named test there? Does each test fail if the feature is removed?
2. What happens with empty input, very long input, HTML in a name, two people saving at once, and a
   control plane that is down?
3. Does any secret reach the control plane, a log, a screen or an error message?
4. Does anything outside this task change behaviour?
5. Would a new admin understand each screen and message?

List only real problems. For each one give the file and line, what goes wrong, and the fix. Put the
worst first. Fix those I agree to. Then give me the numbered list of commands to run.
```

## Prompt 3: Finish a release

```
RELEASE: 1

Do the last task of this release's plan ("Prove the release" or "Prove it").

Give me the full list of commands first, and wait for my output. Record only what the output shows.
If a check was not run, write "Not run". If a test fails, stop and explain the cause before you
change anything, then re-run only the tests that failed.

Finish with three lists: what works, what does not, and what I must decide.
```
