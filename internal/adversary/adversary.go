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

	"github.com/angadv12/custody/internal/envelope"
	"github.com/angadv12/custody/internal/workspace"
)

// threat model assumption for every function here: the attacker has write
// access to the workspace files but has never been issued a key by the
// supervisor. that is the realistic case, because the agent and the ledger
// share a filesystem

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
