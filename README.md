# custody

Cryptographic provenance for agent actions. Every tool call and file write an
agent makes is signed by a key the supervisor issued, chained to the entry
before it, and verifiable **offline** — no network, no model, no running agent.

Agent-produced files are currently trusted by their shape, not their origin. In
[claude-code#54393](https://github.com/anthropics/claude-code/issues/54393)
(Apr 2026, open) an agent wrote a file asserting a user approval that never
happened, downstream agents consumed it as approved, and the reporter ended up
with *"months of false audit reports."* Their diagnosis: *"the filesystem
cannot distinguish agent-written files from user-authored files."*

Custody makes that distinction checkable.

## Try it

```sh
go build -o custody ./cmd/custody

./custody init                                   # self-signed root supervisor
./custody issue reviewer --caps fs.write         # attenuated delegation
./custody record --agent reviewer --kind write \
    --target notes.md --content "real work" --write
./custody verify
# 1 entries, 2 agents, 2 trusted
# OK: every action is signed by a trusted agent and the chain is intact
```

Now attack it. An attacker who can write to the workspace mints their own
perfectly valid keypair and signs an entry claiming to be the supervisor:

```sh
./custody forge --mode selfkey --agent supervisor --target GREENLIGHT.md
./custody verify
# FAIL seq=2 agent=supervisor entry.key_mismatch:
#   entry signed by a key that is not the one registered for this agent
```

And the case that motivated the project — a file that simply appeared:

```sh
printf 'user approved this change\n' > GREENLIGHT.md
./custody attest GREENLIGHT.md
# NO PROVENANCE  GREENLIGHT.md
#   digest 3e72b16105e1... has no signed write in the ledger

./custody attest notes.md
# ATTESTED  notes.md
#   agent reviewer  seq 1  at 2026-08-15T22:59:18Z
```

`verify` exits 2 on findings, `attest` exits 2 with no provenance, so both drop
into CI as-is.

## Use it as a Claude Code hook

Custody needs no changes to any harness. `custody hook` reads a `PreToolUse`
payload on stdin, records a signed entry and returns a permission decision.
Failing to record denies the action rather than letting an unrecorded write
through.

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Write|Edit|Bash",
        "hooks": [{ "type": "command", "command": "custody hook --dir .custody" }]
      }
    ]
  }
}
```

Set `CUSTODY_AGENT` per subagent to attribute actions to the agent that took
them rather than to the supervisor.

## What it checks

| Attack | Detected by |
|---|---|
| Sign with a self-minted keypair | key is not the one registered for the claimed agent |
| Append with no key at all | signature does not verify |
| Edit an earlier entry | signature fails, chain breaks at the next entry |
| Replace a stored artifact | content no longer hashes to the signed digest |
| Give a subagent more authority than its parent | capability attenuation check |
| Act outside a granted capability | capability required by the action kind |
| Write a file and record nothing | `custody attest` |

## Eval harness

Every attack above is a scenario in `evals/scenarios/`, and every scenario
declares the exact set of rules the verifier must report.

```sh
go run ./cmd/custody-eval --scenarios evals/scenarios
# PASS  clean-delegation              rules=[]
# PASS  forged-key                    rules=[entry.key_mismatch]
# ...
# 7/7 scenarios passed
```

Grading is set equality, not containment — a scenario fails when the verifier
misses an attack **and** when it over-reports on a clean workspace, because
false positives are how a security tool gets turned off.

## Design

See [docs/DESIGN.md](docs/DESIGN.md) for the threat model, what v0 does not
defend against, and why signatures cover a canonical length-prefixed encoding
rather than JSON.

Zero third-party dependencies in the trust path: every import is the standard
library or this module.

## Status

v0, week 1 of a 12-week build. Working: identity issuance, capability
attenuation, the signed action chain, content-addressed artifacts, offline
verification, the hook adapter, and the eval harness. Next: Merkle inclusion
proofs, write interception, and AST-based gating.
