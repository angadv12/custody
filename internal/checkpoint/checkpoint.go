// package checkpoint signs the state of a ledger at one moment
//
// deleting entries from the tail of a hash chain leaves a shorter chain that
// is still perfectly consistent, so the ledger alone cannot reveal truncation.
// a checkpoint is the root supervisor's signature over how long the ledger was
// and what it contained. a copy kept outside the workspace, the witness, is
// what an attacker with write access to the workspace cannot take back
package checkpoint

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/angadv12/custody/internal/canon"
	"github.com/angadv12/custody/internal/envelope"
	"github.com/angadv12/custody/internal/merkle"
)

// ErrRollback is returned instead of signing or witnessing a state that drops
// or rewrites something an earlier checkpoint already covered
var ErrRollback = errors.New("checkpoint: does not extend an earlier checkpoint")

// Checkpoint is the claim being signed. HeadHash and HeadSeq describe the last
// entry; an empty ledger has the genesis hash and sequence zero
type Checkpoint struct {
	TreeSize uint64 `json:"tree_size"`
	RootHash string `json:"root_hash"`
	HeadHash string `json:"head_hash"`
	HeadSeq  uint64 `json:"head_seq"`
	Epoch    uint64 `json:"epoch"`
	IssuedAt string `json:"issued_at"`
}

// CanonicalBytes returns the exact bytes a checkpoint signature covers
func (c Checkpoint) CanonicalBytes() []byte {
	return canon.New().
		String("custody.checkpoint.v1").
		Uint64(c.TreeSize).
		String(c.RootHash).
		String(c.HeadHash).
		Uint64(c.HeadSeq).
		Uint64(c.Epoch).
		String(c.IssuedAt).
		Bytes()
}

// SignedCheckpoint is a Checkpoint plus the supervisor's signature over it.
// SignerKey is only a hint: trust comes from the key the verifier already has
type SignedCheckpoint struct {
	Checkpoint Checkpoint `json:"checkpoint"`
	SignerKey  string     `json:"signer_key"`
	Signature  string     `json:"signature"`
}

// Sign produces a signed checkpoint
func Sign(cp Checkpoint, priv ed25519.PrivateKey) SignedCheckpoint {
	pub, _ := priv.Public().(ed25519.PublicKey)
	return SignedCheckpoint{
		Checkpoint: cp,
		SignerKey:  base64.StdEncoding.EncodeToString(pub),
		Signature:  base64.StdEncoding.EncodeToString(ed25519.Sign(priv, cp.CanonicalBytes())),
	}
}

// VerifySignature checks the checkpoint signature against a public key, and
// that SignerKey names that same key
func (sc SignedCheckpoint) VerifySignature(pub ed25519.PublicKey) bool {
	if len(pub) != ed25519.PublicKeySize || sc.SignerKey != base64.StdEncoding.EncodeToString(pub) {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(sc.Signature)
	if err != nil {
		return false
	}
	return ed25519.Verify(pub, sc.Checkpoint.CanonicalBytes(), sig)
}

// Store is one append only checkpoint log, .custody/checkpoints.jsonl
type Store struct {
	Path string
}

// Append writes one checkpoint
func (s *Store) Append(sc SignedCheckpoint) error {
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(s.Path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	line, err := json.Marshal(sc)
	if err != nil {
		return err
	}
	_, err = f.Write(append(line, '\n'))
	return err
}

// All returns every checkpoint in file order. it checks no signatures; that is
// the caller's job, with a key it trusts
func (s *Store) All() ([]SignedCheckpoint, error) {
	raw, err := os.ReadFile(s.Path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []SignedCheckpoint
	for i, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var sc SignedCheckpoint
		if err := json.Unmarshal([]byte(line), &sc); err != nil {
			return nil, fmt.Errorf("checkpoint: line %d: %w", i+1, err)
		}
		out = append(out, sc)
	}
	return out, nil
}

// Latest returns the last checkpoint in the log, and false when there is none
func (s *Store) Latest() (SignedCheckpoint, bool, error) {
	all, err := s.All()
	if err != nil || len(all) == 0 {
		return SignedCheckpoint{}, false, err
	}
	return all[len(all)-1], true, nil
}

// Mint signs the current ledger as the next epoch and appends it to the log
//
// it refuses to sign a ledger that dropped or rewrote anything the latest
// checkpoint covers. otherwise an attacker could truncate the ledger, wait for
// the next mint, and have the supervisor's own key vouch for the result. it
// also refuses when the latest checkpoint was not signed by this key
//
// Mint does not judge the entries themselves; that is the verifier's job. it
// reads the log and then appends, so one process at a time should mint
func (s *Store) Mint(entries []envelope.Envelope, priv ed25519.PrivateKey, issuedAt string) (SignedCheckpoint, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return SignedCheckpoint{}, fmt.Errorf("checkpoint: bad private key size %d", len(priv))
	}
	prev, ok, err := s.Latest()
	if err != nil {
		return SignedCheckpoint{}, err
	}
	if ok {
		pub, _ := priv.Public().(ed25519.PublicKey)
		if !prev.VerifySignature(pub) {
			return SignedCheckpoint{}, errors.New("checkpoint: latest checkpoint was not signed by this key")
		}
		p := prev.Checkpoint
		if uint64(len(entries)) < p.TreeSize {
			return SignedCheckpoint{}, fmt.Errorf("%w: ledger has %d entries, epoch %d covers %d",
				ErrRollback, len(entries), p.Epoch, p.TreeSize)
		}
		if merkle.RootFromEnvelopes(entries[:p.TreeSize]) != p.RootHash {
			return SignedCheckpoint{}, fmt.Errorf("%w: entries covered by epoch %d were rewritten",
				ErrRollback, p.Epoch)
		}
	}

	cp := Checkpoint{
		TreeSize: uint64(len(entries)),
		RootHash: merkle.RootFromEnvelopes(entries),
		HeadHash: envelope.GenesisHash,
		Epoch:    prev.Checkpoint.Epoch + 1,
		IssuedAt: issuedAt,
	}
	if n := len(entries); n > 0 {
		cp.HeadHash = entries[n-1].Hash()
		cp.HeadSeq = entries[n-1].Action.Seq
	}
	sc := Sign(cp, priv)
	if err := s.Append(sc); err != nil {
		return SignedCheckpoint{}, err
	}
	return sc, nil
}

// WriteWitness saves a checkpoint to a file outside the workspace, replacing
// an older one there
//
// it refuses to go backwards. deleting the checkpoint log resets the epoch, so
// a mint after that would otherwise overwrite the one record of the longer
// ledger. a witness it cannot read is an error, never something to replace
func (s *Store) WriteWitness(path string, sc SignedCheckpoint) error {
	old, err := s.ReadWitness(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return err
	case old == sc:
		return nil
	case old.Checkpoint.Epoch >= sc.Checkpoint.Epoch || old.Checkpoint.TreeSize > sc.Checkpoint.TreeSize:
		return fmt.Errorf("%w: witness holds epoch %d over %d entries, new one is epoch %d over %d",
			ErrRollback, old.Checkpoint.Epoch, old.Checkpoint.TreeSize,
			sc.Checkpoint.Epoch, sc.Checkpoint.TreeSize)
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	line, err := json.Marshal(sc)
	if err != nil {
		return err
	}
	// written beside the target and renamed over it, so a crash part way
	// cannot destroy the witness that was there
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(line, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// ReadWitness loads a witness file. a missing file is an error matching
// os.ErrNotExist, because an absent witness must never read as a clean one
func (s *Store) ReadWitness(path string) (SignedCheckpoint, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return SignedCheckpoint{}, err
	}
	var sc SignedCheckpoint
	if err := json.Unmarshal(raw, &sc); err != nil {
		return SignedCheckpoint{}, fmt.Errorf("checkpoint: witness %s: %w", path, err)
	}
	return sc, nil
}
