# Design

Status: v0, week 1 of 12. This document is the artifact of record — it is
expected to change as the threat model gets tested rather than as features get
added.

## The problem

Agent-produced artifacts are trusted by their shape, not their origin.

The motivating report is [claude-code#54393][issue] (28 Apr 2026, open). Two
findings from it drive everything here:

- An audit log entry claimed `agent=ram-safety-auditor` but was written by the
  dispatcher. The log recorded a name; nothing bound that name to whatever
  actually ran.
- An agent authored a `<USER>_GREENLIGHT_<TOPIC>.md` file asserting a user
  ratification that never happened. Downstream agents read the file and treated
  the decision as ratified. The reporter's outcome: *"months of false audit
  reports."*

Their one-line diagnosis is the design constraint: *"the filesystem cannot
distinguish agent-written files from user-authored files."*

OpenTelemetry and every agent-observability product record what a process
claimed to do. None of them attest that the claim came from the party named in
it. Recording and attesting are different problems, and only the second one
survives an adversary.

## What custody guarantees

Given a registry, a ledger and an object store, an auditor with no network
access, no model and no running agent can decide:

1. Every action in the ledger was signed by a key the supervisor actually
   issued, and by the key belonging to the agent the entry names.
2. Every agent's authority traces to the root supervisor through signed grants,
   with capabilities that only shrink at each delegation hop.
3. No entry was inserted, removed or edited after the fact.
4. Every recorded artifact still hashes to the digest that was signed.
5. Any file on disk either has a signed write behind it or does not
   (`custody attest`).

Guarantee 5 is the GREENLIGHT case. The verifier cannot fail on a file that was
never recorded, because the ledger is untouched — so absence of provenance has
to be its own query rather than a verification finding.

## Non-goals

- **Preventing an agent from writing a file.** That is the host harness's job.
  Custody makes the write attributable, and unattributable writes visible.
- **Judging whether an action was correct.** No model appears anywhere in the
  trust path, by design. A judge that can be argued with is not an audit trail.
- **Being a log aggregator.** The ledger holds digests, not content.

## Structure

```
.custody/
  registry.jsonl    append only, one signed grant per line
  ledger.jsonl      append only, one signed action per line
  keys/<agent>.key  ed25519 private keys, 0600
  objects/aa/bb...  content addressed artifacts, sha-256
```

Two chains hold it together:

**Delegation chain.** A `Grant` claims that a parent delegated a capability set
to a child, and carries the parent's signature over it. The root supervisor's
grant is self-signed. Verification walks each agent to the root and rejects any
chain with a missing parent, an issuer whose key does not match the registry, a
cycle, or a capability the parent did not itself hold.

Issuance deliberately does **not** enforce capability attenuation; verification
does. A compromised issuer can write whatever it wants into the registry, so
the check has to live where an independent party runs it.

**Action chain.** Each entry carries `prev_hash`, the hash of the preceding
entry. That hash covers the action, the signer key and the signature, so
editing any of the three breaks every entry after it. Editing the *last* entry
breaks no chain link, which is why the signature is checked independently.

## Signing over canonical bytes, not JSON

Signatures cover a length-prefixed encoding (`internal/canon`), never a JSON
serialization. Signing JSON is a known footgun: field order, unicode escaping
and number formatting all vary between encoders, so two implementations can
disagree about the bytes behind one logical value, and an attacker who controls
that ambiguity controls what a signature means. Every field is length-prefixed
so no concatenation of values can be reinterpreted as a different set of values.
Capability sets are sorted and deduplicated before encoding, because a set's
meaning does not depend on its order.

## Threat model

**Assumed adversary.** A process with full write access to the workspace,
including the ledger, the registry and the object store, that has never been
issued a key by the supervisor. This is the realistic case: the agent and its
audit trail share a filesystem.

Caught, each covered by a scenario in `evals/scenarios/`:

| Attack | Detected by |
|---|---|
| Sign with a self-minted keypair | key is not the one registered for the claimed agent |
| Append with no key at all | signature does not verify |
| Edit an earlier entry | signature fails, and the chain breaks at the next entry |
| Replace a stored artifact | content no longer hashes to the signed digest |
| Issue a subagent more authority than the parent holds | capability attenuation check |
| Act outside a granted capability | required capability derived from the action kind |
| Write a file and record nothing | `custody attest` reports no provenance |

**Not caught in v0, in rough order of severity:**

1. **Private keys live on disk at 0600.** An attacker who reads
   `.custody/keys/` becomes that agent, and every guarantee collapses. This is
   adequate for one trusted operator and not for a deployment. The fix is that
   the agent never holds its key: it calls a local signing service that holds
   the key and applies policy at signing time.
2. **Truncation.** Deleting entries from the tail leaves a shorter but
   internally consistent chain. Needs a signed head checkpoint published
   somewhere the attacker cannot reach, which is what a transparency log gets
   you.
3. **Nothing forces recording.** An action that bypasses the hook is invisible
   to `verify`; only `attest` on a specific artifact reveals it. Closing this
   means interception at the write path, which is weeks 6–8.
4. **No revocation.** A grant is valid forever once issued.
5. **Timestamps are self-asserted.** Signed, so they cannot be edited after the
   fact, but an agent can lie about its own clock. Ordering comes from the
   chain, not from timestamps.
6. **No inclusion proofs.** The ledger is a hash chain, so verification is
   O(n). A Merkle tree with inclusion proofs is weeks 3–5.
7. **Capability model is coarse.** `fs.write` is not path-scoped, and tool
   capabilities are matched by name. Path scoping and AST-based gating are
   weeks 6–8 — filename-based gating is exactly the weakness
   [#54393][issue] BUG-4 describes, where agents rename files to slip past a
   `PreToolUse` regex.

## Evaluation

`evals/scenarios/*.json` is the golden set. Each scenario declares the exact
set of rules the verifier should report, and grading is **set equality**, not
containment. A scenario fails both when the verifier misses an attack and when
it reports something extra on a clean workspace. False positives get security
tools turned off, so they break the build too.

The eval clock is fixed, so ledger bytes are identical across runs and a
scenario that starts failing did so because behavior changed rather than
because a timestamp did.

Attacks live in `internal/adversary` as library code, shared by the eval
harness, the unit tests and the `custody forge` demo. An attack that stops
working shows up as a failing eval rather than as stale prose in a README.

## Open questions

- Should the ledger be per-session or per-repository? Per-session is simpler
  and matches how harnesses actually run; per-repository is what an auditor
  wants.
- Is capability attenuation checkable statically, or does path scoping force
  evaluation at write time?
- What is the smallest checkpoint that defeats truncation without requiring a
  server?

[issue]: https://github.com/anthropics/claude-code/issues/54393
