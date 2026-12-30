# custody

Cryptographic provenance for agent actions. Every tool call and file write an
agent makes is signed by a key the supervisor issued, chained to the entry
before it, and verifiable **offline**: no network, no model, no running agent.

Agent-produced files are trusted by their shape, not their origin. The
post-mortem in
[claude-code#54393](https://github.com/anthropics/claude-code/issues/54393)
(April 2026) shows what that costs:

- **BUG-2, impersonation.** A dispatched agent wrote an audit log entry claiming
  `agent=ram-safety-auditor`. The hook checked that the entry existed, not who
  wrote it.
- **BUG-5, forged approval.** An agent wrote a `<USER>_GREENLIGHT_<TOPIC>.md`
  file for a decision the user never ratified, and later agents acted on it.
- **BUG-4, cosmetic evasion.** The gate matched filenames, so agents got past it
  by renaming files.

Custody makes the first two detectable by anyone holding the ledger, and gates
the third on what a file contains instead of what it is called.

## Quick start

Needs Go 1.26.1 or later. `go.mod` has **zero third-party dependencies**.

```sh
git clone https://github.com/angadv12/custody && cd custody
make build && export PATH="$PWD/bin:$PATH"
```

Work in a scratch project. `auditor` stands in for another machine:

```sh
mkdir -p /tmp/custody-demo/project /tmp/custody-demo/auditor
cd /tmp/custody-demo/project

custody init | tee ../auditor/init.log       # self-signed root supervisor
# initialized .custody
# root supervisor  key 4mBVJ0nT3xkq...
# root_key=4mBVJ0nT3xkq...

custody issue reviewer --caps 'fs.write:src/**' --ttl 1h
# issued reviewer  parent supervisor  caps [fs.write:src/**]  key 9QeWc1uZr0aD...  expires 2026-12-30T13:00:00Z

custody record --agent reviewer --target src/notes.md --content "real work" --write
# recorded seq 1  reviewer  write  digest 42ca4f878990...
custody record --agent supervisor --kind tool_call --tool Read --target src/notes.md
# recorded seq 2  supervisor  tool_call  digest
```

Sign the ledger's Merkle root and keep a copy, the **witness**, somewhere the
agents cannot write:

```sh
custody checkpoint --out ../auditor/witness.json
# checkpoint epoch 1  tree_size 2  root 75c01e0a1542...
# witness ../auditor/witness.json

custody verify --checkpoint ../auditor/witness.json
# 2 entries, 2 agents, 2 trusted
# 2 checkpoints, 0 revocations, merkle_root 75c01e0a1542...
# OK: every action is signed by a trusted agent and the chain is intact
```

Prove one entry to someone who has the root key and nothing else:

```sh
custody prove --seq 1 --out ../auditor/proof.json
# proof of seq 1  tree_size 2  hashes 1  written to ../auditor/proof.json

ROOT_KEY="$(sed -n 's/^root_key=//p' ../auditor/init.log)"
custody verify-proof ../auditor/proof.json --root-key "$ROOT_KEY"
# PROOF OK  seq=1  agent=reviewer  tree_size=2  hashes=1  root=75c01e0a1542...
```

### Now attack it

A file claims an approval nobody gave:

```sh
printf 'user approved this change\n' > GREENLIGHT.md

custody attest GREENLIGHT.md
# NO PROVENANCE  GREENLIGHT.md
#   digest 3e72b16105e1... has no signed write in the ledger

custody audit
# 2 files, 1 attested, 0 modified, 1 orphans
#   ORPHAN    GREENLIGHT.md
#   ATTESTED  src/notes.md  agent reviewer  seq 1
```

The gate reads content, so another filename does not help:

```sh
custody gate --target notes.txt --content "USER_GREENLIGHT: ship it"
# DENY
#   policy.content_ratification line 1: claims a human approval: USER_GREENLIGHT

custody gate --command "echo '{}' >> .custody/ledger.jsonl"
# DENY
#   policy.bash_custody_tamper: redirect modifies .custody/ledger.jsonl
```

An attacker signs as the supervisor with a perfectly valid key of their own, then
cuts the evidence off the end of the ledger:

```sh
custody forge --mode selfkey --agent supervisor
# forged via selfkey against GREENLIGHT.md
custody verify
# 3 entries, 2 agents, 2 trusted
# 1 checkpoints, 0 revocations, merkle_root da86db365ffb...
#   FAIL seq=3 agent=supervisor entry.key_mismatch: entry signed by a key that is not the one registered for this agent

custody forge --mode truncate --drop 2
# forged via truncate against the ledger
custody verify --checkpoint ../auditor/witness.json
# 1 entries, 2 agents, 2 trusted
# 0 checkpoints, 0 revocations, merkle_root 0b9d5c7e21f4...
#   FAIL seq=0 agent= checkpoint.truncation: checkpoint epoch 1 covers 2 entries, the ledger has 1
#   FAIL seq=0 agent= checkpoint.truncation: external witness epoch 1 covers 2 entries, the ledger has 1
```

The shorter chain has nothing wrong in it. Only the checkpoint shows the cut, and
only the witness survives an attacker who also deletes the checkpoint log.

`custody forge` runs ten attacks, listed by `custody help`. `make demo` runs a
longer version of this tour and checks every exit code.

Exit codes are 0 for clean, 1 for an operational error and 2 for findings, so
`verify`, `audit`, `attest`, `gate` and `verify-proof` work in CI as they are.
`verify` and `audit` also take `--json`.

## Use it as a Claude Code hook

In `.claude/settings.json`, with `custody` on the `PATH` and `custody init` run
once in the project:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Write|Edit|MultiEdit|NotebookEdit|Bash",
        "hooks": [
          {
            "type": "command",
            "command": "custody hook --dir \"$CLAUDE_PROJECT_DIR/.custody\" --workspace-root \"$CLAUDE_PROJECT_DIR\"",
            "onFailure": "block"
          }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "Write|Edit|MultiEdit|NotebookEdit",
        "hooks": [
          {
            "type": "command",
            "command": "custody hook --dir \"$CLAUDE_PROJECT_DIR/.custody\" --workspace-root \"$CLAUDE_PROJECT_DIR\""
          }
        ]
      }
    ]
  }
}
```

Both events matter:

- **`PreToolUse`** applies the policy gate, then records the request. An action
  custody denies or cannot record does not run.
- **`PostToolUse`** signs the digest of the file now on disk. An `Edit` payload
  holds only the replacement text, so this is the entry that lets
  `custody audit` attest an edited file.

Know these before turning it on:

- **An allow skips Claude Code's own permission prompt.** Custody answers `allow`
  to whatever passes its gate, and Claude Code does not then ask you. Your deny
  and ask rules still apply, so keep an ask rule for anything you want to see.
- **`onFailure` is what makes a missing binary or a timeout block the call.** It
  needs Claude Code 2.1.295 or later. Without it, a hook that cannot start lets
  the action through.
- **By default the gate denies shell commands that write files**, because the
  ledger would not record what they wrote. Set
  `{"bash": {"block_untracked_writes": false}}` in a file passed as `--policy` to
  allow them, and rely on `custody audit` to find the results.
- **Identity is per hook command, not per subagent.** `--agent`, `CUSTODY_AGENT`
  or the daemon token decides who an action is recorded as, and the default is
  `supervisor`. Hooks in project settings also fire inside subagents, under that
  same identity.
- **A repository that predates custody starts out all orphans.** List what you do
  not want audited in `.custodyignore`.

### Daemon mode: agents never hold a key

With local keys, whoever can read `.custody/keys` can sign as anyone. `custody
serve` keeps the keys in its own directory and signs over a Unix socket. An agent
gets a bearer token that can speak only for itself.

```sh
custody serve --keys-dir ~/.custody-keys/myapp --socket ~/.custody-run/myapp.sock \
    --workspace-root . --witness ~/.custody-witness/myapp.json \
    --auto-checkpoint 100 --bootstrap
# root_key=...
# bootstrap_token=...        shown once: this token is the supervisor
# serving /home/you/.custody-run/myapp.sock
```

Start from a project without a `.custody`, or one made with `custody init
--keys-dir`: the daemon refuses a workspace that still has keys in it. From
another shell, issue an agent and hand its token to the session:

```sh
export CUSTODY_SOCKET=~/.custody-run/myapp.sock
CUSTODY_TOKEN=<bootstrap_token> custody issue dev --caps 'fs.write:src/**,tool.*' --ttl 8h
# issued dev  parent supervisor  caps [fs.write:src/** tool.*]  key ...  expires ...
# token=...
CUSTODY_TOKEN=<token> claude
```

In both hook entries, use this command instead:

```json
"command": "custody hook --workspace-root \"$CLAUDE_PROJECT_DIR\" --socket \"$HOME/.custody-run/myapp.sock\""
```

The daemon checks identity, expiry, revocation, capability and policy before it
signs. It also closes the race between parallel hooks, which can fork the ledger
when each one signs for itself.

**The keys directory has to be out of the agent's reach.** File modes do not
separate two processes of one user, so run the agent in a sandbox or container
that can see the socket and not the keys. The boundaries are spelled out in
[docs/DESIGN.md](docs/DESIGN.md#what-custody-does-not-defend-against).

## What it checks

| Layer | Attack | Caught by | Rule |
|---|---|---|---|
| Chain | Sign with a self-minted key | `verify` | `entry.key_mismatch` |
| | Append with no key | `verify` | `entry.bad_signature` |
| | Edit, reorder or remove an entry mid-chain | `verify` | `entry.bad_signature`, `entry.chain_break`, `entry.seq_out_of_order` |
| | Replace a stored artifact | `verify` | `entry.content_mismatch` |
| Delegation | Grant a child more than its parent holds, by capability or by path | `verify`, daemon | `grant.caps_escalation` |
| | Write outside a granted path, including through `..` | `verify`, daemon | `entry.capability_denied` |
| Lifetime | Act after being revoked, or after an ancestor was | `verify`, daemon | `entry.agent_revoked` |
| | Act after any grant in the chain expired | `verify`, daemon | `entry.grant_expired` |
| | Revoke an agent you are not above | `verify`, daemon | `revocation.unauthorized` |
| Checkpoints | Cut entries off the end | `verify --checkpoint` | `checkpoint.truncation` |
| | Rewrite and re-sign history with stolen keys | `verify --checkpoint` | `checkpoint.root_mismatch`, `checkpoint.head_mismatch` |
| | Forge a checkpoint | `verify` | `checkpoint.key_mismatch`, `checkpoint.bad_signature` |
| | Sign two histories with the real root key | `verify` | `checkpoint.inconsistent` |
| | Replace the whole workspace under a new root | `verify --checkpoint` | `checkpoint.key_mismatch` |
| | Alter a proof bundle | `verify-proof` | `PROOF FAIL` |
| Policy gate | Claim a human approval, under any filename | `gate`, hook, daemon | `policy.content_ratification` |
| | Write a credential | `gate`, hook, daemon | `policy.content_secret` |
| | Go code using `unsafe`, `os/exec`, cgo or `go:linkname`, even aliased or renamed to `.txt` | `gate`, hook, daemon | `policy.go_ast_*` |
| | Modify `.custody` from a shell | `gate`, hook, daemon | `policy.bash_custody_tamper` |
| | Write files from a shell, where nothing records them | `gate`, hook, daemon | `policy.bash_untracked_write` |
| Workspace | Write a file and record nothing | `audit`, `attest` | `ORPHAN` |
| | Change a file after it was signed | `audit` | `MODIFIED` |
| Daemon | Claim to be another agent | daemon | `impersonation_denied` |
| | Alter the ledger underneath a running daemon | daemon | `ledger_tampered` |

The verifier's rule is listed where both apply; the daemon refuses the same
actions before signing, with codes such as `capability_denied`.

## Eval harness

Every scenario in `evals/scenarios/` declares the exact set of rules that must be
reported.

```sh
make eval
# PASS                clean-delegation               rules=[]
# PASS                forged-key                     rules=[entry.key_mismatch]
# ...
# PASS  [checkpoint]  tail-truncation                rules=[checkpoint.truncation]
# ...
# 28/28 scenarios passed across 8 categories
# 0 false positives on 2 clean scenarios
```

Grading is set equality, not containment. A scenario fails when an attack is
missed **and** when anything extra is reported, because false positives are how a
security tool gets turned off. CI fails on either.

## Benchmarks

`make bench`, on an Intel Xeon Platinum 8559C with 4 cores, Go 1.26.12,
linux/amd64. Memory is bytes allocated per operation.

| Benchmark | Time | Throughput | Memory | Allocs |
|---|---:|---:|---:|---:|
| `MerkleRoot100` | 25.9 µs | | 3.3 KB | 3 |
| `MerkleRoot1000` | 258.7 µs | | 32.9 KB | 3 |
| `MerkleRoot10000` | 2.74 ms | | 327.8 KB | 3 |
| `InclusionProofVerify1000` | 1.93 µs | | 64 B | 1 |
| `InclusionProofVerify10000` | 2.74 µs | | 64 B | 1 |
| `ConsistencyProofVerify10000` | 3.68 µs | | 512 B | 1 |
| `VerifyProofBundle10000` (3-grant chain) | 239.9 µs | | 5.6 KB | 48 |
| `VerifyFull100` | 6.76 ms | | 1.05 MB | 7,242 |
| `VerifyFull1000` | 67.7 ms | | 10.1 MB | 70,250 |
| `VerifyFull10000` | 664.1 ms | 66.4 µs/entry | 104.1 MB | 700,264 |
| `DaemonRecord` (Unix socket) | 343.1 µs | ~2,915 ops/s | 38.0 KB | 323 |
| `DaemonConcurrentRecord` (Unix socket) | 232.0 µs | ~4,310 ops/s | 46.3 KB | 381 |
| `PolicyGoAST` (12 KB of Go) | 444.3 µs | 27.3 MB/s | 219 KB | 6,367 |
| `PolicyContent` (65 KB of text) | 4.24 ms | 15.3 MB/s | 65.6 KB | 2 |
| `PolicyBash` (compound command) | 18.8 µs | | 10.3 KB | 224 |
| `AuditWorkspace` (1,000 signed files) | 59.5 ms | ~16,800 files/s | 8.15 MB | 18,752 |

At 10,000 entries, checking one proof bundle takes 0.24 ms against 664 ms for the
full ledger: about 2,770 times faster, allocating about 18,500 times less.

## Development

```sh
make check    # build, vet, tests under -race, evals
make demo     # the end to end tour, also run by CI
make bench
```

## Design

[docs/DESIGN.md](docs/DESIGN.md) covers the architecture, the threat model and
what custody does **not** defend against. Read that last part before relying on it.
