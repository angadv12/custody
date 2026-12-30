package checkpoint

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/angadv12/custody/internal/envelope"
	"github.com/angadv12/custody/internal/identity"
	"github.com/angadv12/custody/internal/merkle"
)

// BundleVersion identifies the proof bundle format
const BundleVersion = "custody.proof.v1"

// maxDelegationDepth matches the bound the full verifier uses
const maxDelegationDepth = 64

// each stage of bundle verification fails with its own error, so a caller can
// tell what was wrong without reading message text
var (
	ErrBundleVersion       = errors.New("checkpoint: unsupported bundle version")
	ErrCheckpointSignature = errors.New("checkpoint: not signed by the trusted root key")
	ErrInclusion           = errors.New("checkpoint: entry is not in the checkpointed ledger")
	ErrGrantChain          = errors.New("checkpoint: grant chain does not reach the trusted root")
	ErrEntrySignature      = errors.New("checkpoint: entry was not signed by the agent it names")
	ErrGrantExpired        = errors.New("checkpoint: grant expired")
	ErrCapabilityDenied    = errors.New("checkpoint: action outside agent capability")
)

// ProofBundle is everything needed to check one entry offline, given only the
// root supervisor's public key. GrantChain runs from the acting agent up to
// the root, both included
type ProofBundle struct {
	Version    string                 `json:"version"`
	Entry      envelope.Envelope      `json:"entry"`
	Inclusion  merkle.InclusionProof  `json:"inclusion"`
	Checkpoint SignedCheckpoint       `json:"checkpoint"`
	GrantChain []identity.SignedGrant `json:"grant_chain"`
}

// BuildProofBundle assembles the bundle for the entry with sequence number
// seq. entries is the ledger, which may have grown since sc was signed, and
// grants is the whole registry
//
// it fails when the ledger no longer matches the checkpoint. it does not check
// signatures or capabilities, since only VerifyProofBundle holds a trusted key
func BuildProofBundle(entries []envelope.Envelope, seq uint64, sc SignedCheckpoint, grants []identity.SignedGrant) (ProofBundle, error) {
	size := sc.Checkpoint.TreeSize
	if uint64(len(entries)) < size {
		return ProofBundle{}, fmt.Errorf("checkpoint: ledger has %d entries, checkpoint covers %d", len(entries), size)
	}
	if seq == 0 || seq > size {
		return ProofBundle{}, fmt.Errorf("checkpoint: seq %d is outside the %d entries the checkpoint covers", seq, size)
	}
	index := int(seq - 1)
	entry := entries[index]
	if entry.Action.Seq != seq {
		return ProofBundle{}, fmt.Errorf("checkpoint: entry %d of the ledger carries seq %d", seq, entry.Action.Seq)
	}

	proof, err := merkle.BuildInclusionProof(merkle.EnvelopeLeaves(entries[:size]), index)
	if err != nil {
		return ProofBundle{}, err
	}
	// the path is built from every covered entry, so it reaches the signed root
	// only if all of them are unchanged
	if !merkle.VerifyInclusionProof(merkle.EnvelopeLeaf(entry), proof, sc.Checkpoint.RootHash) {
		return ProofBundle{}, errors.New("checkpoint: ledger does not match the checkpoint root")
	}

	chain, err := grantChain(entry.Action.AgentID, grants)
	if err != nil {
		return ProofBundle{}, err
	}
	return ProofBundle{
		Version:    BundleVersion,
		Entry:      entry,
		Inclusion:  proof,
		Checkpoint: sc,
		GrantChain: chain,
	}, nil
}

// grantChain walks the registry from an agent to the root. the first grant for
// an id wins, as in identity.Store.Find
func grantChain(agentID string, grants []identity.SignedGrant) ([]identity.SignedGrant, error) {
	byID := make(map[string]identity.SignedGrant, len(grants))
	for _, sg := range grants {
		if _, dup := byID[sg.Grant.AgentID]; !dup {
			byID[sg.Grant.AgentID] = sg
		}
	}
	var chain []identity.SignedGrant
	for cur := agentID; len(chain) < maxDelegationDepth; {
		sg, ok := byID[cur]
		if !ok {
			return nil, fmt.Errorf("checkpoint: agent %q: %w", cur, identity.ErrNotFound)
		}
		chain = append(chain, sg)
		if cur == identity.RootID {
			return chain, nil
		}
		cur = sg.Grant.ParentID
	}
	return nil, fmt.Errorf("checkpoint: delegation chain of %q exceeds depth limit", agentID)
}

// VerifyProofBundle checks one entry against the root supervisor's base64
// public key. it needs no ledger, registry or network, and its cost grows with
// the logarithm of the ledger size
//
// a nil error means the entry was in the ledger the supervisor checkpointed,
// at the position it claims, signed by an agent whose authority traces to the
// supervisor, had not expired and covered the action. it does not mean the
// agent was never revoked, or that an artifact matches the entry's digest: the
// first needs the revocation log and the second needs the content, and a bundle
// carries neither
func VerifyProofBundle(b ProofBundle, rootPubKey string) error {
	if b.Version != BundleVersion {
		return fmt.Errorf("%w: %q", ErrBundleVersion, b.Version)
	}
	root, err := identity.DecodeKey(rootPubKey)
	if err != nil {
		return fmt.Errorf("checkpoint: root key: %w", err)
	}
	if !b.Checkpoint.VerifySignature(root) {
		return ErrCheckpointSignature
	}
	if err := verifyInclusion(b); err != nil {
		return err
	}
	if err := verifyGrantChain(b.GrantChain, b.Entry.Action.AgentID, root); err != nil {
		return err
	}

	// the chain is trusted from here, so its first grant names the agent's key
	agentKey := b.GrantChain[0].Grant.PublicKey
	if b.Entry.SignerKey != agentKey {
		return fmt.Errorf("%w: signer key is not the one granted to %q", ErrEntrySignature, b.Entry.Action.AgentID)
	}
	pub, err := identity.DecodeKey(agentKey)
	if err != nil {
		return fmt.Errorf("%w: agent key: %v", ErrEntrySignature, err)
	}
	if !b.Entry.VerifySignature(pub) {
		return fmt.Errorf("%w: signature does not verify", ErrEntrySignature)
	}
	return verifyAuthority(b.GrantChain, b.Entry.Action)
}

// verifyAuthority checks that the chain still held when the action was taken
// and that the acting agent's own grant covers it. the chain and the action
// must already be authenticated
func verifyAuthority(chain []identity.SignedGrant, a envelope.Action) error {
	// a child may be issued an expiry later than its parent's, so every grant
	// up to the root has to be live, not just the agent's own
	for _, sg := range chain {
		g := sg.Grant
		if g.ExpiresAt == "" {
			continue
		}
		if a.Timestamp == "" {
			return fmt.Errorf("%w: grant of %q expires and the entry has no timestamp", ErrGrantExpired, g.AgentID)
		}
		expired, err := identity.GrantExpired(g, a.Timestamp)
		if err != nil {
			return fmt.Errorf("%w: grant of %q: %v", ErrGrantExpired, g.AgentID, err)
		}
		if expired {
			return fmt.Errorf("%w: grant of %q ended at %s, entry is from %s", ErrGrantExpired, g.AgentID, g.ExpiresAt, a.Timestamp)
		}
	}

	base, target := envelope.RequiredCap(a)
	if base != "" && !identity.CapAllowedTarget(chain[0].Grant.Caps, base, target) {
		return fmt.Errorf("%w: %q may not use %s on %q", ErrCapabilityDenied, a.AgentID, base, target)
	}
	return nil
}

func verifyInclusion(b ProofBundle) error {
	cp, p, e := b.Checkpoint.Checkpoint, b.Inclusion, b.Entry

	// the root hash does not authenticate the tree size or the leaf index on
	// its own, so both are pinned to signed values before the path is checked
	if p.TreeSize < 0 || uint64(p.TreeSize) != cp.TreeSize {
		return fmt.Errorf("%w: proof is for %d entries, checkpoint covers %d", ErrInclusion, p.TreeSize, cp.TreeSize)
	}
	if p.LeafIndex < 0 || uint64(p.LeafIndex)+1 != e.Action.Seq {
		return fmt.Errorf("%w: seq %d is not at leaf %d", ErrInclusion, e.Action.Seq, p.LeafIndex)
	}
	if !merkle.VerifyInclusionProof(merkle.EnvelopeLeaf(e), p, cp.RootHash) {
		return fmt.Errorf("%w: path does not lead to the signed root", ErrInclusion)
	}
	if p.LeafIndex == p.TreeSize-1 && (cp.HeadSeq != e.Action.Seq || cp.HeadHash != e.Hash()) {
		return fmt.Errorf("%w: last entry is not the signed head", ErrInclusion)
	}
	return nil
}

func verifyGrantChain(chain []identity.SignedGrant, agentID string, root ed25519.PublicKey) error {
	fail := func(id, why string) error { return fmt.Errorf("%w: %q: %s", ErrGrantChain, id, why) }

	if len(chain) == 0 {
		return fail(agentID, "no grants")
	}
	if len(chain) > maxDelegationDepth {
		return fail(agentID, "delegation chain exceeds depth limit")
	}

	want := agentID
	seen := make(map[string]bool, len(chain))
	for i, sg := range chain {
		g := sg.Grant
		if g.AgentID != want {
			return fail(want, "next grant is for "+g.AgentID)
		}
		if seen[g.AgentID] {
			return fail(g.AgentID, "delegation chain revisits this agent")
		}
		seen[g.AgentID] = true

		if last := i == len(chain)-1; last {
			if g.AgentID != identity.RootID || g.ParentID != "" {
				return fail(g.AgentID, "chain does not end at a self signed "+identity.RootID)
			}
			if g.PublicKey != base64.StdEncoding.EncodeToString(root) || sg.IssuerKey != g.PublicKey {
				return fail(g.AgentID, "root grant does not carry the trusted root key")
			}
		} else {
			parent := chain[i+1].Grant
			if g.AgentID == identity.RootID || g.ParentID == "" {
				return fail(g.AgentID, "root grant must end the chain")
			}
			if sg.IssuerKey != parent.PublicKey {
				return fail(g.AgentID, "grant was not signed by the key of "+parent.AgentID)
			}
			if !identity.CapsCover(parent.Caps, g.Caps) {
				return fail(g.AgentID, "capabilities exceed those held by "+parent.AgentID)
			}
		}
		if !grantSigned(sg) {
			return fail(g.AgentID, "signature does not verify")
		}
		want = g.ParentID
	}
	return nil
}

func grantSigned(sg identity.SignedGrant) bool {
	issuer, err := identity.DecodeKey(sg.IssuerKey)
	if err != nil {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(sg.Signature)
	if err != nil {
		return false
	}
	return ed25519.Verify(issuer, sg.Grant.CanonicalBytes(), sig)
}
