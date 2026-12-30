package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"

	"github.com/angadv12/custody/internal/checkpoint"
	"github.com/angadv12/custody/internal/envelope"
	"github.com/angadv12/custody/internal/identity"
	"github.com/angadv12/custody/internal/merkle"
	"github.com/angadv12/custody/internal/recorder"
	"github.com/angadv12/custody/internal/workspace"
)

// cmdCheckpoint signs the ledger as it stands
func cmdCheckpoint(args []string) error {
	fs := flag.NewFlagSet("checkpoint", flag.ExitOnError)
	dir, keys := dirFlag(fs), keysFlag(fs)
	out := fs.String("out", "", "also save the checkpoint here, as a witness kept outside the workspace")
	remote := remoteFlags(fs)
	if extra, err := parsePositional(fs, args); err != nil {
		return err
	} else if extra != "" {
		return fmt.Errorf("checkpoint: unexpected argument %q", extra)
	}

	ws := workspace.OpenWithKeysDir(*dir, *keys)
	entries, err := ws.Log.All()
	if err != nil {
		return err
	}
	client := remote.client()
	// a daemon's client may run where the ledger is not, and then has nothing to
	// compare the witness with
	if *out != "" && (client == nil || len(entries) > 0) {
		if err := extendsWitness(ws.Checkpoints, *out, entries); err != nil {
			return err
		}
	}

	var sc checkpoint.SignedCheckpoint
	if client != nil {
		ctx, cancel := remoteContext()
		defer cancel()
		sc, err = client.Checkpoint(ctx)
	} else {
		priv, kerr := ws.IDs.LoadPrivate(identity.RootID)
		if kerr != nil {
			return fmt.Errorf("root key: %w", kerr)
		}
		sc, err = ws.Checkpoints.Mint(entries, priv, recorder.Now())
	}
	if err != nil {
		return err
	}
	cp := sc.Checkpoint
	fmt.Printf("checkpoint epoch %d  tree_size %d  root %s\n", cp.Epoch, cp.TreeSize, short(cp.RootHash))
	if *out != "" {
		if err := ws.Checkpoints.WriteWitness(*out, sc); err != nil {
			return err
		}
		fmt.Printf("witness %s\n", *out)
	}
	return nil
}

// extendsWitness refuses, before anything is signed, a ledger that dropped or
// rewrote what an existing witness covers
//
// WriteWitness alone is not enough. it compares epochs, and each failed attempt
// would leave a higher epoch behind until one was high enough to replace the
// only record of the real ledger
func extendsWitness(store *checkpoint.Store, path string, entries []envelope.Envelope) error {
	old, err := store.ReadWitness(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	cp := old.Checkpoint
	if uint64(len(entries)) < cp.TreeSize {
		return fmt.Errorf("%w: witness %s covers %d entries, the ledger has %d",
			checkpoint.ErrRollback, path, cp.TreeSize, len(entries))
	}
	if merkle.RootFromEnvelopes(entries[:cp.TreeSize]) != cp.RootHash {
		return fmt.Errorf("%w: entries covered by witness %s were rewritten", checkpoint.ErrRollback, path)
	}
	return nil
}

// cmdProve writes a self contained proof of one ledger entry
func cmdProve(args []string) error {
	fs := flag.NewFlagSet("prove", flag.ExitOnError)
	dir := dirFlag(fs)
	seq := fs.Uint64("seq", 0, "sequence number of the entry to prove")
	out := fs.String("out", "", "write the proof here instead of to stdout")
	if extra, err := parsePositional(fs, args); err != nil {
		return err
	} else if extra != "" {
		return fmt.Errorf("prove: unexpected argument %q", extra)
	}
	if *seq == 0 {
		return errors.New("prove needs --seq, counting from 1")
	}

	ws := workspace.Open(*dir)
	entries, err := ws.Log.All()
	if err != nil {
		return err
	}
	if *seq > uint64(len(entries)) {
		return fmt.Errorf("no entry with seq %d: the ledger has %d entries", *seq, len(entries))
	}
	grants, err := ws.IDs.All()
	if err != nil {
		return err
	}
	rootKey, err := registryRootKey(ws)
	if err != nil {
		return err
	}
	sc, err := coveringCheckpoint(ws, rootKey, *seq)
	if err != nil {
		return err
	}
	bundle, err := checkpoint.BuildProofBundle(entries, *seq, sc, grants)
	if err != nil {
		return err
	}
	// building proves nothing about authority, so say now what the auditor
	// would otherwise be the first to find
	if err := checkpoint.VerifyProofBundle(bundle, rootKey); err != nil {
		fmt.Fprintln(os.Stderr, "custody: this proof will not verify:", err)
	}

	if *out == "" {
		return printJSON(bundle)
	}
	raw, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, append(raw, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Printf("proof of seq %d  tree_size %d  hashes %d  written to %s\n",
		*seq, bundle.Inclusion.TreeSize, len(bundle.Inclusion.Hashes), *out)
	return nil
}

// coveringCheckpoint returns the newest checkpoint the root signed over seq.
// anyone can append a line to the log, so ones it did not sign are passed over
func coveringCheckpoint(ws *workspace.Workspace, rootKey string, seq uint64) (checkpoint.SignedCheckpoint, error) {
	pub, err := identity.DecodeKey(rootKey)
	if err != nil {
		return checkpoint.SignedCheckpoint{}, fmt.Errorf("root key: %w", err)
	}
	all, err := ws.Checkpoints.All()
	if err != nil {
		return checkpoint.SignedCheckpoint{}, err
	}
	for i := len(all) - 1; i >= 0; i-- {
		if all[i].Checkpoint.TreeSize >= seq && all[i].VerifySignature(pub) {
			return all[i], nil
		}
	}
	return checkpoint.SignedCheckpoint{}, fmt.Errorf("no checkpoint covers seq %d: run custody checkpoint first", seq)
}

func registryRootKey(ws *workspace.Workspace) (string, error) {
	sg, err := ws.IDs.Find(identity.RootID)
	if err != nil {
		return "", fmt.Errorf("%s in %s: %w", identity.RootID, ws.Dir, err)
	}
	return sg.Grant.PublicKey, nil
}

// cmdVerifyProof checks one proof. given --root-key it opens nothing else, so it
// works on a machine that never saw the workspace
func cmdVerifyProof(args []string) error {
	fs := flag.NewFlagSet("verify-proof", flag.ExitOnError)
	dir := dirFlag(fs)
	rootKey := fs.String("root-key", "", "base64 public key of the root supervisor, instead of the one in --dir")
	path, err := parsePositional(fs, args)
	if err != nil {
		return err
	}
	if path == "" {
		return errors.New("verify-proof takes exactly one proof file")
	}

	key := *rootKey
	if key == "" {
		if key, err = registryRootKey(workspace.Open(*dir)); err != nil {
			return fmt.Errorf("no --root-key, and %w", err)
		}
	}
	if _, err := identity.DecodeKey(key); err != nil {
		return fmt.Errorf("root key: %w", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}

	var b checkpoint.ProofBundle
	err = json.Unmarshal(raw, &b)
	if err == nil {
		err = checkpoint.VerifyProofBundle(b, key)
	}
	if err != nil {
		fmt.Printf("PROOF FAIL: %v\n", err)
		return errFindings
	}
	fmt.Printf("PROOF OK  seq=%d  agent=%s  tree_size=%d  hashes=%d  root=%s\n",
		b.Entry.Action.Seq, b.Entry.Action.AgentID, b.Checkpoint.Checkpoint.TreeSize,
		len(b.Inclusion.Hashes), short(b.Checkpoint.Checkpoint.RootHash))
	return nil
}
