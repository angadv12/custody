// package verify checks a workspace offline
//
// this is the whole point of the project: verification touches no network, no
// model and no running agent. it needs the registry, the ledger, the object
// store, and the revocation and checkpoint logs if there are any. an auditor who
// receives those files a year from now can reach the same verdict
//
// files inside the workspace cannot show that the newest entries, or the logs
// themselves, were deleted. an external witness checkpoint can, so an auditor
// who has one should pass it in Options
package verify

import (
	"crypto/ed25519"
	"fmt"
	"path/filepath"

	"github.com/angadv12/custody/internal/cas"
	"github.com/angadv12/custody/internal/checkpoint"
	"github.com/angadv12/custody/internal/envelope"
	"github.com/angadv12/custody/internal/identity"
	"github.com/angadv12/custody/internal/ledger"
	"github.com/angadv12/custody/internal/merkle"
)

// rule names are stable identifiers so tests and eval fixtures can assert on
// a specific failure rather than on message text
const (
	RuleRootMissing       = "grant.root_missing"
	RuleRootNotSelfSigned = "grant.root_not_self_signed"
	RuleParentMissing     = "grant.parent_missing"
	RuleIssuerMismatch    = "grant.issuer_mismatch"
	RuleGrantBadSignature = "grant.bad_signature"
	RuleCapsEscalation    = "grant.caps_escalation"
	RuleGrantCycle        = "grant.cycle"
	RuleDuplicateAgent    = "grant.duplicate_agent"

	RuleUntrustedAgent    = "entry.untrusted_agent"
	RuleKeyMismatch       = "entry.key_mismatch"
	RuleEntryBadSignature = "entry.bad_signature"
	RuleSeqOutOfOrder     = "entry.seq_out_of_order"
	RuleChainBreak        = "entry.chain_break"
	RuleMissingDigest     = "entry.missing_digest"
	RuleObjectMissing     = "entry.object_missing"
	RuleContentMismatch   = "entry.content_mismatch"
	RuleCapabilityDenied  = "entry.capability_denied"
	RuleAgentRevoked      = "entry.agent_revoked"
	RuleGrantExpired      = "entry.grant_expired"

	RuleRevocationBadSignature = "revocation.bad_signature"
	RuleRevocationUnauthorized = "revocation.unauthorized"

	RuleCheckpointBadSignature = "checkpoint.bad_signature"
	RuleCheckpointKeyMismatch  = "checkpoint.key_mismatch"
	RuleCheckpointTruncation   = "checkpoint.truncation"
	RuleCheckpointRootMismatch = "checkpoint.root_mismatch"
	RuleCheckpointHeadMismatch = "checkpoint.head_mismatch"
	RuleCheckpointInconsistent = "checkpoint.inconsistent"
)

// maxDelegationDepth bounds the parent walk so a cyclic registry cannot hang
// the verifier. real delegation chains are short
const maxDelegationDepth = 64

// Finding is one rule violation
type Finding struct {
	Seq    uint64 `json:"seq,omitempty"`
	Agent  string `json:"agent,omitempty"`
	Rule   string `json:"rule"`
	Detail string `json:"detail"`
}

// Report is the verdict for one workspace
//
// Checkpoints and Revocations count only the ones that passed every check of
// their own, with the external witness counted as one more checkpoint. any that
// did not pass appear in Findings
type Report struct {
	Entries     int       `json:"entries"`
	Agents      int       `json:"agents"`
	Trusted     int       `json:"trusted_agents"`
	MerkleRoot  string    `json:"merkle_root,omitempty"`
	Checkpoints int       `json:"checkpoints,omitempty"`
	Revocations int       `json:"revocations,omitempty"`
	Findings    []Finding `json:"findings"`
}

// Options selects the evidence beyond the registry, ledger and object store
type Options struct {
	// Checkpoints is the workspace's checkpoint log; nil skips it
	Checkpoints *checkpoint.Store

	// WitnessPath is a checkpoint file kept outside the workspace; empty means
	// there is none. a witness that was asked for and cannot be read is an
	// error, never a pass
	WitnessPath string
}

// OK reports whether the workspace verified clean
func (r Report) OK() bool { return len(r.Findings) == 0 }

// Run verifies a workspace using only the files inside it. a workspace that
// was never checkpointed has no checkpoint log, which is not a finding
func Run(ids *identity.Store, lg *ledger.Ledger, objs *cas.Store) (Report, error) {
	return RunWithOptions(ids, lg, objs, Options{
		Checkpoints: &checkpoint.Store{Path: filepath.Join(ids.Root, "checkpoints.jsonl")},
	})
}

// RunWithOptions verifies grants, then revocations, then the action chain, then
// the checkpoints over that chain. each stage relies on the ones before it
func RunWithOptions(ids *identity.Store, lg *ledger.Ledger, objs *cas.Store, opts Options) (Report, error) {
	grants, err := ids.All()
	if err != nil {
		return Report{}, err
	}
	entries, err := lg.All()
	if err != nil {
		return Report{}, err
	}

	revocations, err := ids.Revocations()
	if err != nil {
		return Report{}, err
	}
	var checkpoints []checkpoint.SignedCheckpoint
	if opts.Checkpoints != nil {
		if checkpoints, err = opts.Checkpoints.All(); err != nil {
			return Report{}, err
		}
	}
	var witness *checkpoint.SignedCheckpoint
	if opts.WitnessPath != "" {
		sc, err := new(checkpoint.Store).ReadWitness(opts.WitnessPath)
		if err != nil {
			return Report{}, fmt.Errorf("verify: external witness: %w", err)
		}
		witness = &sc
	}

	leaves := merkle.EnvelopeLeaves(entries)
	rep := Report{Entries: len(entries), Agents: len(grants), MerkleRoot: merkle.RootHex(leaves)}
	byID, trusted := checkGrants(grants, &rep)
	rep.Trusted = len(trusted)
	revoked := checkRevocations(revocations, byID, trusted, &rep)
	checkEntries(entries, byID, trusted, revoked, objs, &rep)
	checkCheckpoints(checkpoints, witness, entries, leaves, byID, trusted, &rep)
	return rep, nil
}

// checkGrants validates the delegation tree and returns the grants by id plus
// the set of agents whose chain reaches the root cleanly
func checkGrants(grants []identity.SignedGrant, rep *Report) (map[string]identity.SignedGrant, map[string]bool) {
	byID := make(map[string]identity.SignedGrant, len(grants))
	for _, sg := range grants {
		if _, dup := byID[sg.Grant.AgentID]; dup {
			rep.add(Finding{Agent: sg.Grant.AgentID, Rule: RuleDuplicateAgent,
				Detail: "agent id issued more than once"})
			continue
		}
		byID[sg.Grant.AgentID] = sg
	}

	root, hasRoot := byID[identity.RootID]
	if !hasRoot {
		rep.add(Finding{Rule: RuleRootMissing, Detail: "registry has no " + identity.RootID + " grant"})
	} else if root.Grant.ParentID != "" || root.IssuerKey != root.Grant.PublicKey {
		rep.add(Finding{Agent: identity.RootID, Rule: RuleRootNotSelfSigned,
			Detail: "root grant must be self signed with an empty parent"})
	}

	// signature and issuer binding, one grant at a time
	valid := make(map[string]bool, len(grants))
	for _, sg := range grants {
		if !checkOneGrant(sg, byID, rep) {
			continue
		}
		valid[sg.Grant.AgentID] = true
	}

	// an agent is trusted only if every grant from it up to the root is valid
	trusted := make(map[string]bool, len(valid))
	for id := range valid {
		if walkToRoot(id, byID, valid, rep) {
			trusted[id] = true
		}
	}
	return byID, trusted
}

func checkOneGrant(sg identity.SignedGrant, byID map[string]identity.SignedGrant, rep *Report) bool {
	g := sg.Grant
	issuer, err := identity.DecodeKey(sg.IssuerKey)
	if err != nil {
		rep.add(Finding{Agent: g.AgentID, Rule: RuleGrantBadSignature, Detail: "issuer key: " + err.Error()})
		return false
	}

	if g.ParentID == "" {
		if g.AgentID != identity.RootID {
			rep.add(Finding{Agent: g.AgentID, Rule: RuleParentMissing,
				Detail: "only " + identity.RootID + " may have an empty parent"})
			return false
		}
	} else {
		parent, ok := byID[g.ParentID]
		if !ok {
			rep.add(Finding{Agent: g.AgentID, Rule: RuleParentMissing,
				Detail: "parent " + g.ParentID + " is not in the registry"})
			return false
		}
		if sg.IssuerKey != parent.Grant.PublicKey {
			rep.add(Finding{Agent: g.AgentID, Rule: RuleIssuerMismatch,
				Detail: "grant was not signed by the registered key of " + g.ParentID})
			return false
		}
		if !identity.CapsCover(parent.Grant.Caps, g.Caps) {
			rep.add(Finding{Agent: g.AgentID, Rule: RuleCapsEscalation,
				Detail: "capabilities exceed those held by " + g.ParentID})
			return false
		}
	}

	if !verifyGrantSig(g, issuer, sg.Signature) {
		rep.add(Finding{Agent: g.AgentID, Rule: RuleGrantBadSignature, Detail: "signature does not verify"})
		return false
	}
	return true
}

func verifyGrantSig(g identity.Grant, issuer ed25519.PublicKey, sig string) bool {
	raw, err := decodeSig(sig)
	if err != nil {
		return false
	}
	return ed25519.Verify(issuer, g.CanonicalBytes(), raw)
}

func walkToRoot(id string, byID map[string]identity.SignedGrant, valid map[string]bool, rep *Report) bool {
	seen := make(map[string]bool)
	cur := id
	for depth := 0; depth < maxDelegationDepth; depth++ {
		if seen[cur] {
			rep.add(Finding{Agent: id, Rule: RuleGrantCycle, Detail: "delegation chain revisits " + cur})
			return false
		}
		seen[cur] = true

		sg, ok := byID[cur]
		if !ok || !valid[cur] {
			return false
		}
		if cur == identity.RootID {
			return true
		}
		cur = sg.Grant.ParentID
	}
	rep.add(Finding{Agent: id, Rule: RuleGrantCycle, Detail: "delegation chain exceeds depth limit"})
	return false
}

func checkEntries(entries []envelope.Envelope, byID map[string]identity.SignedGrant, trusted map[string]bool, revoked map[string]uint64, objs *cas.Store, rep *Report) {
	prevHash := envelope.GenesisHash
	var prevSeq uint64
	chains := make(map[string][]identity.Grant)

	for _, e := range entries {
		a := e.Action

		if a.Seq != prevSeq+1 {
			rep.add(Finding{Seq: a.Seq, Agent: a.AgentID, Rule: RuleSeqOutOfOrder,
				Detail: "expected sequence " + itoa(prevSeq+1)})
		}
		if a.PrevHash != prevHash {
			rep.add(Finding{Seq: a.Seq, Agent: a.AgentID, Rule: RuleChainBreak,
				Detail: "prev_hash does not match the preceding entry"})
		}
		prevHash = e.Hash()
		prevSeq = a.Seq

		sg, known := byID[a.AgentID]
		if !known || !trusted[a.AgentID] {
			rep.add(Finding{Seq: a.Seq, Agent: a.AgentID, Rule: RuleUntrustedAgent,
				Detail: "no valid grant chain for this agent"})
			continue
		}
		if e.SignerKey != sg.Grant.PublicKey {
			rep.add(Finding{Seq: a.Seq, Agent: a.AgentID, Rule: RuleKeyMismatch,
				Detail: "entry signed by a key that is not the one registered for this agent"})
			continue
		}
		pub, err := identity.DecodeKey(e.SignerKey)
		if err != nil || !e.VerifySignature(pub) {
			rep.add(Finding{Seq: a.Seq, Agent: a.AgentID, Rule: RuleEntryBadSignature,
				Detail: "signature does not verify"})
			continue
		}

		chain, ok := chains[a.AgentID]
		if !ok {
			chain = grantChain(a.AgentID, byID)
			chains[a.AgentID] = chain
		}
		checkRevoked(a, chain, revoked, rep)
		checkExpiry(a, chain, rep)

		base, target := envelope.RequiredCap(a)
		if base != "" && !identity.CapAllowedTarget(sg.Grant.Caps, base, target) {
			detail := "action requires capability " + base
			if target != "" {
				detail += fmt.Sprintf(" on %q", target)
			}
			rep.add(Finding{Seq: a.Seq, Agent: a.AgentID, Rule: RuleCapabilityDenied, Detail: detail})
		}

		if a.Kind == envelope.KindWrite {
			checkArtifact(a, objs, rep)
		}
	}
}

// grantChain returns the grants from a trusted agent up to the root, both
// included. trust is what guarantees that the walk ends
func grantChain(id string, byID map[string]identity.SignedGrant) []identity.Grant {
	var chain []identity.Grant
	for {
		g := byID[id].Grant
		chain = append(chain, g)
		if id == identity.RootID {
			return chain
		}
		id = g.ParentID
	}
}

// checkRevoked reports an entry made after the agent, or anyone its authority
// comes from, was revoked
func checkRevoked(a envelope.Action, chain []identity.Grant, revoked map[string]uint64, rep *Report) {
	for _, g := range chain {
		if after, ok := revoked[g.AgentID]; ok && a.Seq > after {
			rep.add(Finding{Seq: a.Seq, Agent: a.AgentID, Rule: RuleAgentRevoked,
				Detail: "authority of " + g.AgentID + " was revoked after sequence " + itoa(after)})
			return
		}
	}
}

// checkExpiry reports an entry made after any grant in the chain ran out. a
// child can be issued an expiry later than its parent's, so its own grant is
// not enough to look at
func checkExpiry(a envelope.Action, chain []identity.Grant, rep *Report) {
	for _, g := range chain {
		if g.ExpiresAt == "" {
			continue
		}
		detail := ""
		if a.Timestamp == "" {
			detail = "grant of " + g.AgentID + " expires and the entry has no timestamp"
		} else if expired, err := identity.GrantExpired(g, a.Timestamp); err != nil {
			detail = "grant of " + g.AgentID + ": " + err.Error()
		} else if expired {
			detail = "grant of " + g.AgentID + " expired at " + g.ExpiresAt
		} else {
			continue
		}
		rep.add(Finding{Seq: a.Seq, Agent: a.AgentID, Rule: RuleGrantExpired, Detail: detail})
		return
	}
}

func checkArtifact(a envelope.Action, objs *cas.Store, rep *Report) {
	if a.Digest == "" {
		rep.add(Finding{Seq: a.Seq, Agent: a.AgentID, Rule: RuleMissingDigest,
			Detail: "write action carries no content digest"})
		return
	}
	if !objs.Has(a.Digest) {
		rep.add(Finding{Seq: a.Seq, Agent: a.AgentID, Rule: RuleObjectMissing,
			Detail: "no stored object for digest " + a.Digest})
		return
	}
	content, err := objs.Get(a.Digest)
	if err != nil {
		rep.add(Finding{Seq: a.Seq, Agent: a.AgentID, Rule: RuleObjectMissing, Detail: err.Error()})
		return
	}
	if cas.Digest(content) != a.Digest {
		rep.add(Finding{Seq: a.Seq, Agent: a.AgentID, Rule: RuleContentMismatch,
			Detail: "stored object does not hash to the signed digest"})
	}
}

func (r *Report) add(f Finding) { r.Findings = append(r.Findings, f) }
