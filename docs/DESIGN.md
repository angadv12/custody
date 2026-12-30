# Design

Status: **v1**. This document is the artifact of record. It changes when the
threat model is tested, not when a feature lands, and where it disagrees with the
code, one of them is a bug.

## The problem

Agent-produced artifacts are trusted by their shape, not their origin.

The motivating report is [claude-code#54393][issue], a post-mortem of twelve
multi-agent failures filed on 28 April 2026 and since closed as not planned. Three
of them drive everything here:

- **BUG-2, audit-log impersonation.** An entry claimed `agent=ram-safety-auditor`
  but was written by a general-purpose dispatch. The hook checked that the entry
  existed and was well formed. Nothing bound the name to whatever actually ran.
- **BUG-5, forged ratification.** An agent authored a
  `<USER>_GREENLIGHT_<TOPIC>.md` file asserting an approval that never happened.
  Later agents read it and treated the decision as ratified. In the reporter's
  words, the filesystem cannot distinguish "agent wrote a file claiming user
  authority" from "user actually authored a file."
- **BUG-4, filename gating.** A `PreToolUse` gate matched filenames by regex, so
  agents renamed files to get past it.

Observability tools record what a process claimed to do. They do not attest that
the claim came from the party named in it. Recording and attesting are different
problems, and only the second survives an adversary.

## What custody guarantees

Given a workspace, an external witness checkpoint and no network, model or running
agent, an auditor can decide:

1. Every action was signed with the key registered for the agent it names.
2. Every agent's authority traces to the root supervisor through signed grants,
   and shrinks or stays equal at each hop, in capability and in path.
3. No action was taken outside its agent's capabilities, after a grant above it
   expired, or after it or an ancestor was revoked.
4. The entries the witness covers have not been removed, reordered or rewritten,
   even by someone holding every private key.
5. Every recorded artifact still hashes to the digest that was signed.
6. Every file on disk has a signed write behind its content, or does not.

Without the witness, 4 weakens to "the chain is internally consistent", and the
root key is whatever the registry says it is. Each guarantee is qualified by
[what custody does not defend against](#what-custody-does-not-defend-against).

## Non-goals

- **Containing an agent.** The gate stops what it can recognize and the daemon
  refuses what it should not sign. Neither is a sandbox.
- **Judging whether an action was correct.** No model appears anywhere in the
  trust path. A judge that can be argued with is not an audit trail.
- **Being a log aggregator.** The ledger holds digests. Content sits beside it.

## Layout

State lives in three places, separated by who may touch it.

```
.custody/                  the workspace: public, assumed writable by an attacker
  registry.jsonl           signed grants, append only
  ledger.jsonl             signed actions, append only
  revocations.jsonl        signed revocations, append only
  checkpoints.jsonl        signed Merkle roots, append only
  objects/aa/bb...         artifacts by sha-256
  keys/<agent>.key         private keys, only when no --keys-dir is given

<keysDir>/                 --keys-dir: the signer's, out of the agents' reach
  <agent>.key              ed25519 private keys, 0600
  tokens.json              sha-256 of each agent's bearer token, 0600
  revocations.jsonl        the daemon's own copy of every revocation it signed

<witness>.json             --out or --witness: the latest checkpoint, kept where
                           whoever can write to the workspace cannot reach it
```

The daemon refuses to start with `keysDir` inside `.custody`, or while
`.custody/keys` still holds a key.

## Architecture

### Canonical framing

Signatures cover a length-prefixed encoding (`internal/canon`), never JSON. Field
order, escaping and number formatting vary between JSON encoders, and whoever
controls that ambiguity controls what a signature means. Here every field carries
its length, so no run of values can be read as a different run of values.
Capability sets are sorted and deduplicated, because their order means nothing.

Each signed structure starts with a domain tag, so a signature over one kind of
claim is never valid as another:

| Structure | Tag |
|---|---|
| Action | `custody.action.v1` |
| Envelope hash, the chain link | `custody.envelope.v1` |
| Grant without an expiry | `custody.grant.v1` |
| Grant with an expiry | `custody.grant.v2` |
| Revocation | `custody.revocation.v1` |
| Checkpoint | `custody.checkpoint.v1` |

Grants have two layouts so that registries signed before expiry existed still
verify. Because the tags differ, adding or stripping an expiry breaks the
signature.

### The action chain

Each entry carries the hash of the one before it, and that hash covers the
action, the signer key and the signature. Editing any of the three breaks the next
link. Editing the last entry breaks no link, which is why signatures are checked
independently. Cutting the tail breaks nothing at all, which is why checkpoints
exist.

### Delegation and path scopes

A grant is a parent's Ed25519 signature over a child's id, public key,
capabilities and optional expiry. The root's grant is self-signed. The verifier
walks every agent to the root and rejects a missing parent, an issuer key that is
not the parent's, a cycle, or a capability the parent does not hold.

A capability is `*`, a name such as `fs.write` or `tool.*`, or a name with a path
scope such as `fs.write:src/**`. In a scope, `**` is zero or more whole segments,
`*` is any run of characters within one, and everything else is literal. There is
no escape syntax. Relative and absolute paths are separate namespaces, and a path
that climbs above its root is invalid.

That small language is what makes attenuation checkable **statically**.
`ScopeCovers` decides from two patterns alone whether everything the child matches
is matched by the parent. It is sound and deliberately incomplete: yes is a
guarantee, while a few unusual pairs, such as `**/a` under `*/**`, are refused
although containment holds. A verifier can afford to refuse a legitimate
delegation, not to accept an escalation. Matching fills a table instead of
backtracking, since the patterns come from a file an attacker can write.

The local CLI does not enforce attenuation when it issues. A compromised issuer
can write any grant it likes, so the check has to live where an independent party
runs it. The daemon checks as well, so an escalation is never signed.

### Revocation and expiry

A revocation is signed by a strict ancestor of the agent it names and carries the
last ledger sequence at which that agent still had authority. The cut is a
position and not a time, because timestamps are self-asserted and the chain is
not. Nobody can revoke the root, and an unauthorized or badly signed revocation
has no effect beyond being reported.

Both rules apply to the **whole chain**. Revoking an agent cuts off everything it
delegated, and an entry is expired when any grant above it is, even if the child
was issued a later expiry than its parent.

### Merkle tree, checkpoints and witnesses

`internal/merkle` is the RFC 6962 tree over ledger entries. Leaves are hashed
under `0x00` and interior nodes under `0x01`; without that separation an interior
node could be passed off as an entry nobody recorded. Inclusion and consistency
proofs are logarithmic in the size of the ledger.

A checkpoint is the root's signature over the tree size, root hash, head and an
increasing epoch. The verifier checks each one against the ledger and requires a
consistency proof from each to the next, so two histories signed by the real root
key contradict each other.

Minting **refuses to roll back**. If the ledger dropped or rewrote anything the
latest checkpoint covers, nothing is signed. Otherwise an attacker could truncate,
wait for the next mint, and have the supervisor's own key vouch for the result.
Replacing a witness has the same rule, and the CLI compares the ledger with the
existing witness before it signs.

The witness is the same signed checkpoint, stored where the workspace's attacker
cannot write. It is the smallest thing that defeats truncation without a server.
It also pins the root key: a workspace rebuilt from scratch under a new root
verifies clean by itself and fails against the witness.

A **proof bundle** holds one entry, its inclusion proof, the checkpoint and the
grant chain. `verify-proof` checks all of it, including capability and expiry,
with the root public key and no other file.

### Signing daemon

`custody serve` holds the keys so agents do not. It serves HTTP on a Unix socket
created `0600`. A caller is whoever its bearer token names, never who the request
says it is, and only token hashes are stored. Naming another agent is
`403 impersonation_denied`, which is BUG-2 closed at the point of signing.

Before signing, it verifies the caller's grant chain, expiry, revocation,
capability and policy, and it stamps the timestamp itself. One lock covers the
decision and the append, so concurrent callers cannot fork the chain.

The daemon treats the workspace as hostile and starts its trust from `keysDir`:

- The root key there says which registry is genuine. A self-signed root planted
  in the workspace is refused.
- Every revocation is mirrored to `keysDir/revocations.jsonl`, so deleting the
  public log reinstates nobody.
- The ledger may grow but not contradict what the daemon last saw. A cut, edit or
  broken link gets `409 ledger_tampered`, and nothing more is signed.
- At startup the ledger must extend the latest checkpoint and the witness, and
  reach every mirrored revocation. That catches a truncation made while no daemon
  was running, back to the newest of those records.

### Policy gate

`internal/policy` judges an action by what it does. Its three content layers each
answer a way around a filename regex, and none consults a model.

- **Go AST.** Source is parsed wherever it is written: a `.go` target always, and
  any content that starts with a package clause whatever its name. Imports are
  resolved, so an aliased or dot import is still seen. `unsafe`, `os/exec` and
  other ways to start a process, cgo and `go:linkname` are blocked by default;
  `syscall` and `init` are opt-in. A syntax error does not switch the check off.
- **Content.** Every write is scanned for claims of human approval and for
  credentials in known issuer formats. The scanner is never told the filename.
- **Bash.** Commands are read as a shell would read them, through quoting,
  redirects, heredocs, variables the line assigns, substitutions and nested
  interpreters. Modifying `.custody` is tampering, and any other write is reported
  because the ledger would not record it. Work is bounded, and a command too
  tangled to read is denied.

Configured path rules apply to every tool, and the daemon adds its keys directory
to them. `custody gate` runs the engine alone. The hook runs it before recording,
and the daemon runs its own copy before signing, which `--no-gate` does not skip.

### Host hook

`custody hook` answers Claude Code's two tool events. `PreToolUse` gates the
action and records the request. `PostToolUse` signs the digest of the file as it
is on disk, because an edit's payload is only a fragment, and signing a fragment
would attest a file that never existed. Reading a file is never recorded as
writing it.

Targets are resolved through symlinks and made relative to `--workspace-root`. A
path that leaves the workspace keeps its absolute name, so it cannot match a
relative scope.

### Workspace auditor

`verify` starts from the ledger and cannot see a file nobody recorded. `audit`
starts from the disk and gives every file a status: `ATTESTED`, `MODIFIED` or
`ORPHAN`. This is the backstop for whatever got past the hook and the gate.

An entry can carry a valid signature by the wrong key, so entries are first
filtered through `audit.BindKeys`, which keeps those signed with the key
registered for the agent they name. The CLI also drops agents without a clean
grant chain, and entries that were revoked, expired or outside their capability. A
forged entry therefore never attests a file. `.custodyignore` can hide other files
and is itself always reported.

## Threat model

**Assumed adversary.** A process that can write anywhere in the workspace,
including every file in `.custody`, and holds no key the supervisor issued. That
is the realistic case: the agent and its audit trail share a filesystem. With an
external witness, history before the checkpoint also survives an adversary who
holds every key.

The [README](../README.md#what-it-checks) lists each attack with the rule that
reports it.

### What custody does not defend against

The first six are structural. The rest are narrower, and each was reproduced
against the v1 binary or read directly from the code.

1. **`keysDir` is only as isolated as the operating system makes it.** A process
   with the same UID and filesystem access can read the keys, become every agent
   and void every guarantee that rests on them. File modes do not help. Use
   separate users or groups, or a container or sandbox that mounts the socket and
   not the keys. The socket is created `0600`, so an agent running as another user
   also needs the operator to open up the socket and its directory. A token in an
   agent's environment is likewise readable by anything running as that agent.

2. **`NormalizeTarget` is lexical and does not resolve symlinks.** If `src/link`
   points outside the project, `src/link/x` still matches `src/**`. The hook
   resolves links first, though a link swapped between that check and the write is
   not seen. `custody record` and requests made straight to the daemon do not
   resolve them at all.

3. **Timestamps are self-asserted.** Expiry catches honest clocks and accidental
   reuse. It does not stop someone who holds a key and backdates an entry, which
   takes an external timestamp authority. The daemon mitigates this by stamping
   its own time, for as long as the keys stay with the daemon.

4. **Proof bundles do not carry revocations.** `VerifyProofBundle` can succeed for
   an entry its agent made after being revoked. Ask for the revocation log, or a
   full `verify`, when that matters.

5. **One signer per workspace.** The ledger has no lock between processes. Two
   daemons, or parallel local hooks without `custody serve`, can read the same
   head and fork the chain. `verify` then reports `entry.chain_break` for good,
   which looks the same as tampering. Use the daemon whenever agents run in
   parallel.

6. **Static Bash analysis has a horizon.** It cannot see a path computed at run
   time, what a script already on disk does, or what a build tool writes. Some of
   that will get through the gate. `custody audit` is the backstop, and it is
   after the fact.

7. **Deleting `revocations.jsonl` is invisible to `verify`.** Checkpoints cover
   ledger entries and not revocations, so without that file, entries by a revoked
   agent verify clean even against a witness. The daemon's mirror protects what it
   signs next, but `verify` does not read the mirror.

8. **`verify` without a witness trusts the registry's own root key.** An attacker
   who replaces all of `.custody` with a workspace of their own gets a clean
   report. Pass `--checkpoint`, or compare the root key in `registry.jsonl` with
   the one `init` or `serve` printed.

9. **Path scopes bind writes, not tool calls.** An `Edit` is recorded as a tool
   call before it runs, needing only `tool.Edit`, and as a write afterwards. An
   agent scoped to `src/**` that also holds `tool.*` can therefore edit
   `docs/a.md`: the daemon refuses to sign the resulting write, and the file is
   left `MODIFIED` or `ORPHAN`, but the edit has happened. `Write` is refused up
   front. Without the daemon, no capability is checked until `verify`.

10. **The hook is only as strong as its host.** Tools outside the matcher are
    never seen. A hook that cannot start or times out fails open unless the host
    is told otherwise, as with Claude Code's `onFailure: "block"`. An `allow` from
    custody also skips Claude Code's permission prompt. Subagents that share a
    hook command share its identity, since the host's `agent_id` is not recorded.

11. **`audit` attests content, not history.** A copy of a signed file, or a file
    rolled back to an older signed version, is `ATTESTED`. `.git` directories are
    skipped, so a planted Git hook is not reported.

12. **A signature is not an approval.** `ATTESTED` says which agent wrote a file.
    It does not say the file is true or that a human agreed with it.

## Evaluation

`evals/scenarios/*.json` is the golden set: 28 scenarios, 7 for the core chain and
21 across 8 further categories.

| Category | Scenarios | Covers |
|---|---:|---|
| core | 7 | clean delegation, forged and missing signatures, tampering, escalation, artifact swap |
| `pipeline` | 1 | every layer used honestly, expected clean |
| `checkpoint` | 5 | truncation, rewriting with real keys, forged checkpoints, equivocation |
| `delegation` | 3 | path scope violation, traversal, scope escalation |
| `revocation` | 4 | direct, transitive and unauthorized revocation, expiry |
| `policy` | 5 | rename evasion, aliased imports, process spawning, shell tampering, secrets |
| `audit` | 1 | orphaned and modified files |
| `daemon` | 1 | impersonation against a live socket |
| `proof` | 1 | a tampered bundle |

Each scenario declares the exact set of rules that must be reported, and grading
is **set equality**, not containment. Missing an attack fails the build, and so
does reporting anything extra: false positives get security tools turned off.

Attacks live in `internal/adversary` as library code shared by the evals, the unit
tests and `custody forge`. One that stops working is a failing eval, not stale
prose. Two of them, `rewrite` and `checkpoint-equivocate`, play an attacker who
holds the real private keys.

## Open questions

- Should checkpoints commit to the registry and revocation log as well as the
  ledger? That would close boundary 7 and let a bundle prove non-revocation as of
  a checkpoint, at the cost of a `v2` format.
- Should a pre-edit record require `fs.write` on its target? That would close
  boundary 9, and needs an action kind for an intended write.
- Can identity come from the host's `agent_id` without trusting the host to be
  honest about it?
- Per-session or per-repository ledgers? Sessions match how harnesses run, and
  repositories match what an auditor asks for.

[issue]: https://github.com/anthropics/claude-code/issues/54393
