
## Commands a person runs (handoff)

For the commands below, this section replaces the request-approval-and-retry workflow above. Do not try
them, and do not request or wait for approval. Do your reads and edits first, then hand over.

A person runs:
- `git add`, `git commit`, `git stash`, `git push`, and anything that rewrites or discards work
- deletions
- interpreters and unknown programs (for example `python`, `node`, `go run`, scripts)
- package installs
- network calls, including `gh`

Hand over one numbered list: the exact commands in order, in the person's shell, what each affects, and the
result to expect. Then check the result with reads or with the output they paste. Do not report a command as
done until you have seen its result.

Permanent denials (credentials, policy files, self-approval, developer override) are not handed over: stop
and report them.
