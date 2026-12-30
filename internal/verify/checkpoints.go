package verify

import (
	"fmt"

	"github.com/angadv12/custody/internal/checkpoint"
	"github.com/angadv12/custody/internal/envelope"
	"github.com/angadv12/custody/internal/identity"
	"github.com/angadv12/custody/internal/merkle"
)

// checkCheckpoints compares the ledger with every state the root supervisor
// signed, and those states with each other. leaves are the merkle leaves of
// entries; witness is nil when there is none
//
// only checkpoints the root really signed are compared with anything. what an
// unauthenticated one claims about the ledger is not evidence
func checkCheckpoints(log []checkpoint.SignedCheckpoint, witness *checkpoint.SignedCheckpoint, entries []envelope.Envelope, leaves [][]byte, byID map[string]identity.SignedGrant, trusted map[string]bool, rep *Report) {
	rootKey := ""
	if trusted[identity.RootID] {
		rootKey = byID[identity.RootID].Grant.PublicKey
	}

	signed := make([]checkpoint.Checkpoint, 0, len(log))
	for _, sc := range log {
		name := "checkpoint epoch " + itoa(sc.Checkpoint.Epoch)
		if !checkpointSigned(name, sc, rootKey, rep) {
			continue
		}
		ok := checkAgainstLedger(name, sc.Checkpoint, entries, leaves, rep)
		if n := len(signed); n > 0 {
			ok = checkExtends(signed[n-1], sc.Checkpoint, leaves, rep) && ok
		}
		if ok {
			rep.Checkpoints++
		}
		signed = append(signed, sc.Checkpoint)
	}

	if witness == nil {
		return
	}
	name := "external witness epoch " + itoa(witness.Checkpoint.Epoch)
	if !checkpointSigned(name, *witness, rootKey, rep) {
		return
	}
	ok := checkAgainstLedger(name, witness.Checkpoint, entries, leaves, rep)
	if checkWitness(witness.Checkpoint, signed, leaves, rep) && ok {
		rep.Checkpoints++
	}
}

// checkpointSigned reports whether the trusted root key signed sc. an empty
// rootKey means the registry has no trusted root
func checkpointSigned(name string, sc checkpoint.SignedCheckpoint, rootKey string, rep *Report) bool {
	if rootKey == "" || sc.SignerKey != rootKey {
		rep.add(Finding{Agent: identity.RootID, Rule: RuleCheckpointKeyMismatch,
			Detail: name + " was not signed by the registered key of a trusted " + identity.RootID})
		return false
	}
	pub, err := identity.DecodeKey(rootKey)
	if err != nil || !sc.VerifySignature(pub) {
		rep.add(Finding{Agent: identity.RootID, Rule: RuleCheckpointBadSignature,
			Detail: name + ": signature does not verify"})
		return false
	}
	return true
}

// checkAgainstLedger checks that the ledger still starts with exactly the
// entries the checkpoint covers
func checkAgainstLedger(name string, cp checkpoint.Checkpoint, entries []envelope.Envelope, leaves [][]byte, rep *Report) bool {
	if uint64(len(entries)) < cp.TreeSize {
		rep.add(Finding{Rule: RuleCheckpointTruncation,
			Detail: fmt.Sprintf("%s covers %d entries, the ledger has %d", name, cp.TreeSize, len(entries))})
		return false
	}

	ok := true
	if merkle.RootHex(leaves[:cp.TreeSize]) != cp.RootHash {
		rep.add(Finding{Seq: cp.HeadSeq, Rule: RuleCheckpointRootMismatch,
			Detail: fmt.Sprintf("%s: the first %d entries are not the ones that were signed", name, cp.TreeSize)})
		ok = false
	}
	headHash, headSeq := envelope.GenesisHash, uint64(0)
	if cp.TreeSize > 0 {
		head := entries[cp.TreeSize-1]
		headHash, headSeq = head.Hash(), head.Action.Seq
	}
	if cp.HeadHash != headHash || cp.HeadSeq != headSeq {
		rep.add(Finding{Seq: cp.HeadSeq, Rule: RuleCheckpointHeadMismatch,
			Detail: fmt.Sprintf("%s: entry %d is not the signed head", name, cp.TreeSize)})
		ok = false
	}
	return ok
}

// checkExtends checks that curr could honestly have been signed after prev: a
// later epoch, over a ledger that only grew
//
// both roots are the root's own signatures, so a failure here means either the
// ledger under them was rewritten or the supervisor's key signed two histories
func checkExtends(prev, curr checkpoint.Checkpoint, leaves [][]byte, rep *Report) bool {
	fail := func(why string) bool {
		rep.add(Finding{Seq: curr.HeadSeq, Rule: RuleCheckpointInconsistent,
			Detail: fmt.Sprintf("checkpoint epoch %d does not extend epoch %d: %s", curr.Epoch, prev.Epoch, why)})
		return false
	}

	if curr.Epoch <= prev.Epoch {
		return fail("epochs must increase")
	}
	if curr.TreeSize < prev.TreeSize {
		return fail(fmt.Sprintf("it covers %d entries, fewer than the %d before", curr.TreeSize, prev.TreeSize))
	}
	// two signatures over the same size contradict each other whatever the
	// ledger holds now, so this does not wait for the entries to be there
	if curr.TreeSize == prev.TreeSize && (curr.RootHash != prev.RootHash || curr.HeadHash != prev.HeadHash) {
		return fail("they sign different entries at the same size")
	}
	if uint64(len(leaves)) < curr.TreeSize {
		return true // already reported as truncation, and nothing to prove with
	}
	first, second := int(prev.TreeSize), int(curr.TreeSize)
	proof, err := merkle.BuildConsistencyProof(leaves[:second], first)
	if err != nil {
		return fail(err.Error())
	}
	if !merkle.VerifyConsistencyProof(first, second, prev.RootHash, curr.RootHash, proof) {
		return fail("no consistency proof from this ledger connects the two roots")
	}
	return true
}

// checkWitness places the witness among the workspace's own checkpoints by
// epoch and checks it against its neighbors there. each epoch is signed once,
// so a different checkpoint at the witness's epoch means the log was replaced
//
// a log that simply lacks the witness's epoch is not a finding: the witness has
// been compared with the ledger directly, so nothing is hidden by the gap
func checkWitness(w checkpoint.Checkpoint, signed []checkpoint.Checkpoint, leaves [][]byte, rep *Report) bool {
	var before, after *checkpoint.Checkpoint
	inLog := false
	for i := range signed {
		cp := &signed[i]
		switch {
		case cp.Epoch == w.Epoch:
			if *cp != w {
				rep.add(Finding{Seq: w.HeadSeq, Rule: RuleCheckpointInconsistent,
					Detail: fmt.Sprintf("external witness and workspace hold different checkpoints for epoch %d", w.Epoch)})
				return false
			}
			inLog = true
		case cp.Epoch < w.Epoch:
			if before == nil || cp.Epoch > before.Epoch {
				before = cp
			}
		default:
			if after == nil || cp.Epoch < after.Epoch {
				after = cp
			}
		}
	}

	if inLog {
		return true // its neighbors were checked with the log
	}

	ok := true
	if before != nil {
		ok = checkExtends(*before, w, leaves, rep)
	}
	if after != nil {
		ok = checkExtends(w, *after, leaves, rep) && ok
	}
	return ok
}
