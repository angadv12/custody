package verify

import (
	"github.com/angadv12/custody/internal/identity"
)

// checkRevocations validates the revocation log and returns, for each agent
// validly revoked, the last sequence number at which it still had authority.
// where several revocations name one agent the earliest cut wins
//
// a revocation that fails here has no effect. otherwise anyone able to write
// the file could switch off an agent they have no authority over
func checkRevocations(srs []identity.SignedRevocation, byID map[string]identity.SignedGrant, trusted map[string]bool, rep *Report) map[string]uint64 {
	revoked := make(map[string]uint64)
	for _, sr := range srs {
		r := sr.Revocation
		fail := func(rule, why string) {
			rep.add(Finding{Agent: r.RevokedBy, Rule: rule, Detail: "revocation of " + r.AgentID + ": " + why})
		}

		revoker, known := byID[r.RevokedBy]
		if !known || !trusted[r.RevokedBy] {
			fail(RuleRevocationUnauthorized, "no valid grant chain for the revoking agent")
			continue
		}
		// the key comes from the registry. IssuerKey is written by whoever wrote
		// the revocation, so on its own it proves nothing
		if sr.IssuerKey != revoker.Grant.PublicKey {
			fail(RuleRevocationBadSignature, "issuer key is not the one registered for the revoking agent")
			continue
		}
		pub, err := identity.DecodeKey(revoker.Grant.PublicKey)
		if err != nil || !sr.VerifySignature(pub) {
			fail(RuleRevocationBadSignature, "signature does not verify")
			continue
		}
		// nothing is above the root, so this also refuses revoking the root
		if !identity.IsAncestor(r.RevokedBy, r.AgentID, byID) {
			fail(RuleRevocationUnauthorized, "the revoking agent is not above it in the delegation tree")
			continue
		}

		rep.Revocations++
		if after, ok := revoked[r.AgentID]; !ok || r.EffectiveSeq < after {
			revoked[r.AgentID] = r.EffectiveSeq
		}
	}
	return revoked
}
