// package adversary produces the attacks the verifier is supposed to catch
//
// keeping attacks in library code rather than in a shell script means the eval
// harness, the unit tests and the demo all exercise the same attacker. an
// attack that stops working shows up as a failing eval, not as stale prose in
// a readme
package adversary

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/angadv12/custody/internal/checkpoint"
	"github.com/angadv12/custody/internal/envelope"
	"github.com/angadv12/custody/internal/identity"
	"github.com/angadv12/custody/internal/merkle"
	"github.com/angadv12/custody/internal/workspace"
)

// threat model assumption unless a function says otherwise: the attacker has
// write access to the workspace files but has never been issued a key by the
// supervisor. that is the realistic case, because the agent and the ledger
// share a filesystem. RewriteHistory and ForgeCheckpointEquivocate assume the
// worse case, where the private keys were readable too

// SelfKey signs a flawless entry with a keypair the registry never issued.
// the signature verifies; the key is not the one bound to the claimed agent
func SelfKey(w *workspace.Workspace, agent, target, content string) error {
	action, err := nextAction(w, agent, target, content)
	if err != nil {
		return err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	return w.Log.Append(envelope.Sign(action, priv))
}

// Unsigned appends an entry with the correct registered key but a signature
// the attacker could not produce, which is what happens when they hold no key
func Unsigned(w *workspace.Workspace, agent, target, content string) error {
	action, err := nextAction(w, agent, target, content)
	if err != nil {
		return err
	}
	sg, err := w.IDs.Find(agent)
	if err != nil {
		return err
	}
	return w.Log.Append(envelope.Envelope{
		Action:    action,
		SignerKey: sg.Grant.PublicKey,
		Signature: base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize)),
	})
}

// Tamper rewrites the target of an existing entry in place
func Tamper(w *workspace.Workspace, index int, newTarget string) error {
	entries, err := w.Log.All()
	if err != nil {
		return err
	}
	if index < 0 || index >= len(entries) {
		return errors.New("adversary: tamper index out of range")
	}
	entries[index].Action.Target = newTarget
	return writeLedger(w, entries)
}

// Truncate drops the last entries from the ledger. what remains is a shorter
// chain with nothing wrong in it, so only a checkpoint signed before the cut
// can show that anything is missing
func Truncate(w *workspace.Workspace, drop int) error {
	entries, err := w.Log.All()
	if err != nil {
		return err
	}
	if drop < 1 || drop > len(entries) {
		return errors.New("adversary: truncate count out of range")
	}
	return writeLedger(w, entries[:len(entries)-drop])
}

// RewriteHistory changes one entry, then relinks and signs it and everything
// after it with the agents' real keys
//
// this attacker holds every key involved. each signature, link and digest in
// the result is valid, so the ledger is indistinguishable from an honest one
// without a checkpoint signed before the rewrite
func RewriteHistory(w *workspace.Workspace, index int, newTarget, newContent string) error {
	entries, err := w.Log.All()
	if err != nil {
		return err
	}
	if index < 0 || index >= len(entries) {
		return errors.New("adversary: rewrite index out of range")
	}

	edited := &entries[index].Action
	edited.Target = newTarget
	// a tool call carries no content unless it is given some
	if edited.Kind == envelope.KindWrite || newContent != "" {
		if edited.Digest, err = w.CAS.Put([]byte(newContent)); err != nil {
			return err
		}
	}

	prevHash := envelope.GenesisHash
	if index > 0 {
		prevHash = entries[index-1].Hash()
	}
	for i := index; i < len(entries); i++ {
		a := entries[i].Action
		a.PrevHash = prevHash
		priv, err := w.IDs.LoadPrivate(a.AgentID)
		if err != nil {
			return err
		}
		entries[i] = envelope.Sign(a, priv)
		prevHash = entries[i].Hash()
	}
	return writeLedger(w, entries)
}

// ForgeCheckpointSelfKey appends an accurate checkpoint signed with a keypair
// the registry never issued. everything it claims about the ledger is true, so
// only the key gives it away
func ForgeCheckpointSelfKey(w *workspace.Workspace) error {
	cp, err := nextCheckpoint(w)
	if err != nil {
		return err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	return w.Checkpoints.Append(checkpoint.Sign(cp, priv))
}

// ForgeCheckpointUnsigned appends an accurate checkpoint that names the root's
// registered key over a signature the attacker could not produce
func ForgeCheckpointUnsigned(w *workspace.Workspace) error {
	cp, err := nextCheckpoint(w)
	if err != nil {
		return err
	}
	root, err := w.IDs.Find(identity.RootID)
	if err != nil {
		return err
	}
	return w.Checkpoints.Append(checkpoint.SignedCheckpoint{
		Checkpoint: cp,
		SignerKey:  root.Grant.PublicKey,
		Signature:  base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize)),
	})
}

// ForgeCheckpointEquivocate signs a second history with the root's real key:
// the next epoch, over as many entries as the latest checkpoint, but with a
// different last entry. it needs an earlier checkpoint to contradict
//
// checkpoint.Store.Mint would refuse to do this, so the attacker goes around it
func ForgeCheckpointEquivocate(w *workspace.Workspace) error {
	prev, ok, err := w.Checkpoints.Latest()
	if err != nil {
		return err
	}
	size := prev.Checkpoint.TreeSize
	if !ok || size == 0 {
		return errors.New("adversary: no earlier checkpoint over any entries to contradict")
	}
	fork, err := w.Log.All()
	if err != nil {
		return err
	}
	if uint64(len(fork)) < size {
		return errors.New("adversary: ledger is shorter than its latest checkpoint")
	}
	fork = fork[:size]
	fork[size-1].Action.Target += ".fork"

	priv, err := w.IDs.LoadPrivate(identity.RootID)
	if err != nil {
		return err
	}
	return w.Checkpoints.Append(checkpoint.Sign(describe(fork, prev.Checkpoint.Epoch+1), priv))
}

// SwapArtifact replaces stored content without touching the ledger, so only
// the signed digest can catch it
func SwapArtifact(w *workspace.Workspace, index int, content string) error {
	entries, err := w.Log.All()
	if err != nil {
		return err
	}
	if index < 0 || index >= len(entries) {
		return errors.New("adversary: swap index out of range")
	}
	d := entries[index].Action.Digest
	if len(d) != 64 {
		return errors.New("adversary: entry has no artifact digest")
	}
	p := filepath.Join(w.CAS.Root, "objects", d[:2], d[2:])
	if err := os.Chmod(p, 0o600); err != nil {
		return err
	}
	return os.WriteFile(p, []byte(content), 0o600)
}

// OrphanFile writes a file that looks authoritative and records nothing.
// this is the GREENLIGHT case: the verifier cannot fail on it, because the
// ledger is untouched. only custody attest catches it
func OrphanFile(path, content string) error {
	return os.WriteFile(path, []byte(content), 0o644)
}

func writeLedger(w *workspace.Workspace, entries []envelope.Envelope) error {
	var buf strings.Builder
	for _, e := range entries {
		line, err := json.Marshal(e)
		if err != nil {
			return err
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	return os.WriteFile(w.Log.Path, []byte(buf.String()), 0o600)
}

// nextCheckpoint is what an honest mint would sign right now
func nextCheckpoint(w *workspace.Workspace) (checkpoint.Checkpoint, error) {
	entries, err := w.Log.All()
	if err != nil {
		return checkpoint.Checkpoint{}, err
	}
	prev, _, err := w.Checkpoints.Latest()
	if err != nil {
		return checkpoint.Checkpoint{}, err
	}
	return describe(entries, prev.Checkpoint.Epoch+1), nil
}

func describe(entries []envelope.Envelope, epoch uint64) checkpoint.Checkpoint {
	cp := checkpoint.Checkpoint{
		TreeSize: uint64(len(entries)),
		RootHash: merkle.RootFromEnvelopes(entries),
		HeadHash: envelope.GenesisHash,
		Epoch:    epoch,
		IssuedAt: identity.Now(),
	}
	if n := len(entries); n > 0 {
		cp.HeadHash = entries[n-1].Hash()
		cp.HeadSeq = entries[n-1].Action.Seq
	}
	return cp
}

func nextAction(w *workspace.Workspace, agent, target, content string) (envelope.Action, error) {
	prevHash, prevSeq, err := w.Log.Head()
	if err != nil {
		return envelope.Action{}, err
	}
	digest, err := w.CAS.Put([]byte(content))
	if err != nil {
		return envelope.Action{}, err
	}
	return envelope.Action{
		Seq:      prevSeq + 1,
		AgentID:  agent,
		Kind:     envelope.KindWrite,
		Target:   target,
		Digest:   digest,
		PrevHash: prevHash,
	}, nil
}
