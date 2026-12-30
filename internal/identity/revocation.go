package identity

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"path/filepath"

	"github.com/angadv12/custody/internal/canon"
)

// maxDelegationDepth bounds the parent walk so a cyclic registry cannot hang
// it. the verifier applies the same limit
const maxDelegationDepth = 64

// Revocation is the claim that RevokedBy withdrew AgentID's authority. entries
// by AgentID or its descendants with a sequence above EffectiveSeq are invalid.
// the cut is a ledger position rather than a time because timestamps are self
// asserted and the chain is not
type Revocation struct {
	AgentID      string `json:"agent_id"`
	RevokedBy    string `json:"revoked_by"`
	EffectiveSeq uint64 `json:"effective_seq"`
	Reason       string `json:"reason"`
	RevokedAt    string `json:"revoked_at"`
}

// SignedRevocation is a Revocation plus the revoking agent's signature over it
type SignedRevocation struct {
	Revocation Revocation `json:"revocation"`
	IssuerKey  string     `json:"issuer_key"`
	Signature  string     `json:"signature"`
}

// CanonicalBytes returns the exact bytes a revocation signature covers
func (r Revocation) CanonicalBytes() []byte {
	return canon.New().
		String("custody.revocation.v1").
		String(r.AgentID).
		String(r.RevokedBy).
		Uint64(r.EffectiveSeq).
		String(r.Reason).
		String(r.RevokedAt).
		Bytes()
}

// VerifySignature checks the revocation signature against a public key. the
// caller supplies the key registered for RevokedBy; IssuerKey is only a claim
func (sr SignedRevocation) VerifySignature(pub ed25519.PublicKey) bool {
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(sr.Signature)
	if err != nil {
		return false
	}
	return ed25519.Verify(pub, sr.Revocation.CanonicalBytes(), sig)
}

// RevocationsPath is the append only log of revocations
func (s *Store) RevocationsPath() string { return filepath.Join(s.Root, "revocations.jsonl") }

// Revoke signs a revocation of agentID as revokedBy and records it
//
// whether revokedBy had the authority is deliberately not checked, nor whether
// agentID exists. anyone holding a key can write this file directly, so the
// check has to live in the verifier, and an adversary needs a way to exercise it
func (s *Store) Revoke(agentID, revokedBy string, effectiveSeq uint64, reason string) (SignedRevocation, error) {
	if err := checkAgentID(agentID); err != nil {
		return SignedRevocation{}, err
	}
	issuer, err := s.Find(revokedBy)
	if err != nil {
		return SignedRevocation{}, fmt.Errorf("identity: revoker %q: %w", revokedBy, err)
	}
	priv, err := s.LoadPrivate(revokedBy)
	if err != nil {
		return SignedRevocation{}, err
	}

	r := Revocation{
		AgentID:      agentID,
		RevokedBy:    revokedBy,
		EffectiveSeq: effectiveSeq,
		Reason:       reason,
		RevokedAt:    Now(),
	}
	sr := SignedRevocation{
		Revocation: r,
		IssuerKey:  issuer.Grant.PublicKey,
		Signature:  base64.StdEncoding.EncodeToString(ed25519.Sign(priv, r.CanonicalBytes())),
	}
	if err := s.AppendRevocation(sr); err != nil {
		return SignedRevocation{}, err
	}
	return sr, nil
}

// AppendRevocation adds a revocation to the log exactly as given
func (s *Store) AppendRevocation(sr SignedRevocation) error {
	return appendLine(s.RevocationsPath(), sr)
}

// Revocations returns every revocation in the order recorded
func (s *Store) Revocations() ([]SignedRevocation, error) {
	return readLines[SignedRevocation](s.RevocationsPath(), "revocations")
}

// IsAncestor reports whether ancestor sits strictly above descendant in the
// delegation tree. the root is above every other agent, including ones missing
// from byID, and nothing is above the root whatever its grant claims
//
// this only follows parent ids. it does not check signatures, so byID should
// hold grants the caller has already verified
func IsAncestor(ancestor, descendant string, byID map[string]SignedGrant) bool {
	if descendant == RootID || ancestor == descendant {
		return false
	}
	if ancestor == RootID {
		return true
	}
	cur := descendant
	for depth := 0; depth < maxDelegationDepth; depth++ {
		sg, ok := byID[cur]
		if !ok {
			return false
		}
		cur = sg.Grant.ParentID
		if cur == "" || cur == RootID {
			return false
		}
		if cur == ancestor {
			return true
		}
	}
	return false
}
