// package verify checks a workspace offline
//
// this is the whole point of the project: verification touches no network, no
// model and no running agent. it needs the registry, the ledger and the object
// store, and nothing else. an auditor who receives those three directories a
// year from now can reach the same verdict
package verify

import (
	"crypto/ed25519"

	"github.com/angadv12/custody/internal/cas"
	"github.com/angadv12/custody/internal/envelope"
	"github.com/angadv12/custody/internal/identity"
	"github.com/angadv12/custody/internal/ledger"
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
type Report struct {
	Entries  int       `json:"entries"`
	Agents   int       `json:"agents"`
	Trusted  int       `json:"trusted_agents"`
	Findings []Finding `json:"findings"`
}

// OK reports whether the workspace verified clean
func (r Report) OK() bool { return len(r.Findings) == 0 }

// Run verifies grants first, then the action chain
func Run(ids *identity.Store, lg *ledger.Ledger, objs *cas.Store) (Report, error) {
	grants, err := ids.All()
	if err != nil {
		return Report{}, err
	}
	entries, err := lg.All()
	if err != nil {
		return Report{}, err
	}

	rep := Report{Entries: len(entries), Agents: len(grants)}
	byID, trusted := checkGrants(grants, &rep)
	rep.Trusted = len(trusted)
	checkEntries(entries, byID, trusted, objs, &rep)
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

func checkEntries(entries []envelope.Envelope, byID map[string]identity.SignedGrant, trusted map[string]bool, objs *cas.Store, rep *Report) {
	prevHash := envelope.GenesisHash
	var prevSeq uint64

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

		if want := requiredCap(a); want != "" && !identity.CapAllowed(sg.Grant.Caps, want) {
			rep.add(Finding{Seq: a.Seq, Agent: a.AgentID, Rule: RuleCapabilityDenied,
				Detail: "action requires capability " + want})
		}

		if a.Kind == envelope.KindWrite {
			checkArtifact(a, objs, rep)
		}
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

// requiredCap maps an action onto the capability it needs. keeping this in one
// function means the policy is auditable in one place rather than scattered
func requiredCap(a envelope.Action) string {
	switch a.Kind {
	case envelope.KindWrite:
		return "fs.write"
	case envelope.KindToolCall:
		if a.Tool == "" {
			return ""
		}
		return "tool." + a.Tool
	default:
		return ""
	}
}

func (r *Report) add(f Finding) { r.Findings = append(r.Findings, f) }
