package checkpoint_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/angadv12/custody/internal/checkpoint"
	"github.com/angadv12/custody/internal/envelope"
	"github.com/angadv12/custody/internal/identity"
	"github.com/angadv12/custody/internal/merkle"
)

const issuedAt = "2026-08-15T00:00:00Z"

// fixture is a workspace with a three level delegation chain, in memory apart
// from the checkpoint log
type fixture struct {
	keys    map[string]ed25519.PrivateKey
	grants  []identity.SignedGrant
	entries []envelope.Envelope
	store   *checkpoint.Store
}

func newKey(t testing.TB) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func pub64(priv ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
}

func signGrant(g identity.Grant, issuer ed25519.PrivateKey) identity.SignedGrant {
	return identity.SignedGrant{
		Grant:     g,
		IssuerKey: pub64(issuer),
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(issuer, g.CanonicalBytes())),
	}
}

func (f *fixture) issue(t testing.TB, id, parent string, caps ...string) {
	t.Helper()
	f.keys[id] = newKey(t)
	issuer := id
	if parent != "" {
		issuer = parent
	}
	f.grants = append(f.grants, signGrant(identity.Grant{
		AgentID: id, PublicKey: pub64(f.keys[id]), ParentID: parent, Caps: caps, IssuedAt: issuedAt,
	}, f.keys[issuer]))
}

// record appends an entry that claims to be from agent, signed by key
func (f *fixture) record(agent, target string, key ed25519.PrivateKey) {
	prev := envelope.GenesisHash
	if n := len(f.entries); n > 0 {
		prev = f.entries[n-1].Hash()
	}
	f.entries = append(f.entries, envelope.Sign(envelope.Action{
		Seq: uint64(len(f.entries) + 1), AgentID: agent, Kind: envelope.KindWrite,
		Target: target, PrevHash: prev, Timestamp: issuedAt,
	}, key))
}

func newFixture(t testing.TB, n int) *fixture {
	t.Helper()
	f := &fixture{
		keys:  map[string]ed25519.PrivateKey{},
		store: &checkpoint.Store{Path: filepath.Join(t.TempDir(), ".custody", "checkpoints.jsonl")},
	}
	f.issue(t, identity.RootID, "", "fs.write", "tool.*")
	f.issue(t, "worker", identity.RootID, "fs.write", "tool.Read")
	f.issue(t, "subworker", "worker", "fs.write")
	agents := []string{"subworker", "worker", identity.RootID}
	for i := 0; i < n; i++ {
		id := agents[i%len(agents)]
		f.record(id, fmt.Sprintf("file-%d.md", i), f.keys[id])
	}
	return f
}

func (f *fixture) root() ed25519.PrivateKey { return f.keys[identity.RootID] }
func (f *fixture) rootPub() string          { return pub64(f.root()) }

func (f *fixture) mint(t testing.TB) checkpoint.SignedCheckpoint {
	t.Helper()
	sc, err := f.store.Mint(f.entries, f.root(), issuedAt)
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	return sc
}

func (f *fixture) bundle(t testing.TB, seq uint64, sc checkpoint.SignedCheckpoint) checkpoint.ProofBundle {
	t.Helper()
	b, err := checkpoint.BuildProofBundle(f.entries, seq, sc, f.grants)
	if err != nil {
		t.Fatalf("bundle %d: %v", seq, err)
	}
	return b
}

func flip64(t testing.TB, s string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	raw[0] ^= 1
	return base64.StdEncoding.EncodeToString(raw)
}

func TestSignatureCoversEveryField(t *testing.T) {
	priv := newKey(t)
	pub := priv.Public().(ed25519.PublicKey)
	sc := checkpoint.Sign(checkpoint.Checkpoint{
		TreeSize: 3, RootHash: "aa", HeadHash: "bb", HeadSeq: 3, Epoch: 2, IssuedAt: issuedAt,
	}, priv)
	if !sc.VerifySignature(pub) {
		t.Fatal("genuine checkpoint does not verify")
	}

	cases := map[string]func(*checkpoint.SignedCheckpoint){
		"tree_size":  func(s *checkpoint.SignedCheckpoint) { s.Checkpoint.TreeSize-- },
		"root_hash":  func(s *checkpoint.SignedCheckpoint) { s.Checkpoint.RootHash = "ab" },
		"head_hash":  func(s *checkpoint.SignedCheckpoint) { s.Checkpoint.HeadHash = "bc" },
		"head_seq":   func(s *checkpoint.SignedCheckpoint) { s.Checkpoint.HeadSeq-- },
		"epoch":      func(s *checkpoint.SignedCheckpoint) { s.Checkpoint.Epoch++ },
		"issued_at":  func(s *checkpoint.SignedCheckpoint) { s.Checkpoint.IssuedAt = "" },
		"shifted":    func(s *checkpoint.SignedCheckpoint) { s.Checkpoint.RootHash, s.Checkpoint.HeadHash = "aab", "b" },
		"signature":  func(s *checkpoint.SignedCheckpoint) { s.Signature = flip64(t, s.Signature) },
		"not base64": func(s *checkpoint.SignedCheckpoint) { s.Signature = "!" },
		"no sig":     func(s *checkpoint.SignedCheckpoint) { s.Signature = "" },
		"signer_key": func(s *checkpoint.SignedCheckpoint) { s.SignerKey = pub64(newKey(t)) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			bad := sc
			mutate(&bad)
			if bad.VerifySignature(pub) {
				t.Fatal("tampered checkpoint verified")
			}
		})
	}
	if sc.VerifySignature(newKey(t).Public().(ed25519.PublicKey)) {
		t.Error("verified against a key that did not sign it")
	}
	if sc.VerifySignature(nil) {
		t.Error("verified against an empty key")
	}
}

func TestMintDescribesLedger(t *testing.T) {
	f := newFixture(t, 0)
	if _, ok, err := f.store.Latest(); ok || err != nil {
		t.Fatalf("latest of a missing log: ok=%v err=%v", ok, err)
	}
	empty := f.mint(t).Checkpoint
	if empty.TreeSize != 0 || empty.Epoch != 1 || empty.HeadSeq != 0 ||
		empty.HeadHash != envelope.GenesisHash || empty.RootHash != merkle.RootHex(nil) {
		t.Fatalf("empty ledger checkpoint: %+v", empty)
	}

	for i := 0; i < 5; i++ {
		f.record("worker", "a.md", f.keys["worker"])
	}
	sc := f.mint(t)
	want := checkpoint.Checkpoint{
		TreeSize: 5, RootHash: merkle.RootFromEnvelopes(f.entries), HeadHash: f.entries[4].Hash(),
		HeadSeq: 5, Epoch: 2, IssuedAt: issuedAt,
	}
	if sc.Checkpoint != want {
		t.Fatalf("got %+v, want %+v", sc.Checkpoint, want)
	}
	if !sc.VerifySignature(f.root().Public().(ed25519.PublicKey)) {
		t.Fatal("minted checkpoint does not verify")
	}

	all, err := f.store.All()
	if err != nil || len(all) != 2 {
		t.Fatalf("got %d checkpoints, err %v", len(all), err)
	}
	if latest, ok, err := f.store.Latest(); err != nil || !ok || latest != sc {
		t.Fatalf("latest: %+v ok=%v err=%v", latest, ok, err)
	}
}

// signing a truncated or rewritten ledger would make the supervisor's own key
// vouch for the attack
func TestMintRefusesRollback(t *testing.T) {
	f := newFixture(t, 6)
	f.mint(t)

	if _, err := f.store.Mint(f.entries[:4], f.root(), issuedAt); !errors.Is(err, checkpoint.ErrRollback) {
		t.Errorf("truncated ledger: got %v", err)
	}
	rewritten := append([]envelope.Envelope(nil), f.entries...)
	rewritten[2].Action.Target = "GREENLIGHT.md"
	if _, err := f.store.Mint(append(rewritten, f.entries[0]), f.root(), issuedAt); !errors.Is(err, checkpoint.ErrRollback) {
		t.Errorf("rewritten ledger: got %v", err)
	}
	if _, err := f.store.Mint(f.entries, newKey(t), issuedAt); err == nil {
		t.Error("minted on top of a checkpoint signed by another key")
	}
	if _, err := f.store.Mint(f.entries, nil, issuedAt); err == nil {
		t.Error("minted without a key")
	}
	if all, err := f.store.All(); err != nil || len(all) != 1 {
		t.Errorf("a refused mint changed the log: %d checkpoints, err %v", len(all), err)
	}
}

func TestStoreReportsCorruptLog(t *testing.T) {
	f := newFixture(t, 1)
	f.mint(t)
	log, err := os.OpenFile(f.store.Path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.WriteString("{not json\n"); err != nil {
		t.Fatal(err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.All(); err == nil {
		t.Error("All read a corrupt log")
	}
	if _, _, err := f.store.Latest(); err == nil {
		t.Error("Latest read a corrupt log")
	}
	if _, err := f.store.Mint(f.entries, f.root(), issuedAt); err == nil {
		t.Error("Mint signed on top of a corrupt log")
	}
}

func TestWitnessRoundTripAndRollback(t *testing.T) {
	f := newFixture(t, 3)
	path := filepath.Join(t.TempDir(), "outside", "witness.json")
	if _, err := f.store.ReadWitness(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing witness: got %v", err)
	}

	first := f.mint(t)
	f.record("worker", "later.md", f.keys["worker"])
	second := f.mint(t)
	for _, sc := range []checkpoint.SignedCheckpoint{first, second, second} {
		if err := f.store.WriteWitness(path, sc); err != nil {
			t.Fatalf("write epoch %d: %v", sc.Checkpoint.Epoch, err)
		}
		if got, err := f.store.ReadWitness(path); err != nil || got != sc {
			t.Fatalf("read back %+v, err %v", got, err)
		}
	}
	if err := f.store.WriteWitness(path, first); !errors.Is(err, checkpoint.ErrRollback) {
		t.Errorf("older checkpoint: got %v", err)
	}

	// truncate the ledger and delete the log, then mint as if nothing happened
	if err := os.Remove(f.store.Path); err != nil {
		t.Fatal(err)
	}
	f.entries = f.entries[:2]
	for i := 0; i < 3; i++ {
		if err := f.store.WriteWitness(path, f.mint(t)); !errors.Is(err, checkpoint.ErrRollback) {
			t.Errorf("mint %d after a wiped log: got %v", i+1, err)
		}
	}
	if got, err := f.store.ReadWitness(path); err != nil || got != second {
		t.Errorf("witness was replaced: %+v, err %v", got, err)
	}

	if err := os.WriteFile(path, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.store.WriteWitness(path, second); err == nil {
		t.Error("overwrote a witness it could not read")
	}
	left, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(left) != 1 {
		t.Errorf("temporary files left behind: %v, err %v", left, err)
	}
}

func TestBundleVerifiesForEveryEntry(t *testing.T) {
	f := newFixture(t, 21)
	sc := f.mint(t)
	// the ledger keeps growing after the checkpoint, and old bundles still build
	f.record("worker", "later.md", f.keys["worker"])

	for seq := uint64(1); seq <= 21; seq++ {
		raw, err := json.Marshal(f.bundle(t, seq, sc))
		if err != nil {
			t.Fatal(err)
		}
		var b checkpoint.ProofBundle
		if err := json.Unmarshal(raw, &b); err != nil {
			t.Fatal(err)
		}
		if err := checkpoint.VerifyProofBundle(b, f.rootPub()); err != nil {
			t.Fatalf("seq %d: %v", seq, err)
		}
	}
	if got := len(f.bundle(t, 1, sc).GrantChain); got != 3 {
		t.Errorf("subworker chain has %d grants, want 3", got)
	}
}

func TestBuildBundleRejectsBadInput(t *testing.T) {
	f := newFixture(t, 6)
	sc := f.mint(t)
	f.record("worker", "later.md", f.keys["worker"])

	for _, seq := range []uint64{0, 7, 8, ^uint64(0)} {
		if _, err := checkpoint.BuildProofBundle(f.entries, seq, sc, f.grants); err == nil {
			t.Errorf("seq %d: built a bundle for an entry the checkpoint does not cover", seq)
		}
	}
	if _, err := checkpoint.BuildProofBundle(f.entries[:5], 1, sc, f.grants); err == nil {
		t.Error("built from a truncated ledger")
	}
	// the edit is to another entry than the one being proved
	edited := append([]envelope.Envelope(nil), f.entries...)
	edited[4].Action.Target = "GREENLIGHT.md"
	if _, err := checkpoint.BuildProofBundle(edited, 1, sc, f.grants); err == nil {
		t.Error("built from an edited ledger")
	}
	renumbered := append([]envelope.Envelope(nil), f.entries...)
	renumbered[0].Action.Seq = 2
	if _, err := checkpoint.BuildProofBundle(renumbered, 1, sc, f.grants); err == nil {
		t.Error("built for an entry out of sequence")
	}
	if _, err := checkpoint.BuildProofBundle(f.entries, 1, sc, f.grants[:2]); !errors.Is(err, identity.ErrNotFound) {
		t.Errorf("unknown agent: got %v", err)
	}
	cyclic := []identity.SignedGrant{
		{Grant: identity.Grant{AgentID: "subworker", ParentID: "worker"}},
		{Grant: identity.Grant{AgentID: "worker", ParentID: "subworker"}},
	}
	if _, err := checkpoint.BuildProofBundle(f.entries, 1, sc, cyclic); err == nil {
		t.Error("built from a cyclic registry")
	}
}

// every mutation starts from a bundle that verifies, and must fail at the
// stage meant to catch it rather than by accident somewhere else
func TestTamperedBundleIsRejected(t *testing.T) {
	f := newFixture(t, 13)
	sc := f.mint(t)
	attacker := newKey(t)
	other := f.bundle(t, 4, sc)

	cases := []struct {
		name   string
		want   error
		mutate func(b *checkpoint.ProofBundle)
	}{
		{"version", checkpoint.ErrBundleVersion, func(b *checkpoint.ProofBundle) { b.Version = "custody.proof.v2" }},

		{"checkpoint tree size", checkpoint.ErrCheckpointSignature, func(b *checkpoint.ProofBundle) { b.Checkpoint.Checkpoint.TreeSize++ }},
		{"checkpoint signature", checkpoint.ErrCheckpointSignature, func(b *checkpoint.ProofBundle) { b.Checkpoint.Signature = flip64(t, b.Checkpoint.Signature) }},
		{"checkpoint signed by attacker", checkpoint.ErrCheckpointSignature, func(b *checkpoint.ProofBundle) {
			b.Checkpoint = checkpoint.Sign(b.Checkpoint.Checkpoint, attacker)
		}},
		{"attacker checkpoint naming the root key", checkpoint.ErrCheckpointSignature, func(b *checkpoint.ProofBundle) {
			b.Checkpoint = checkpoint.Sign(b.Checkpoint.Checkpoint, attacker)
			b.Checkpoint.SignerKey = f.rootPub()
		}},
		{"checkpoint signed by a real agent", checkpoint.ErrCheckpointSignature, func(b *checkpoint.ProofBundle) {
			b.Checkpoint = checkpoint.Sign(b.Checkpoint.Checkpoint, f.keys["worker"])
		}},

		{"entry target", checkpoint.ErrInclusion, func(b *checkpoint.ProofBundle) { b.Entry.Action.Target = "GREENLIGHT.md" }},
		{"entry signature", checkpoint.ErrInclusion, func(b *checkpoint.ProofBundle) { b.Entry.Signature = flip64(t, b.Entry.Signature) }},
		{"entry re-signed", checkpoint.ErrInclusion, func(b *checkpoint.ProofBundle) { b.Entry = envelope.Sign(b.Entry.Action, attacker) }},
		{"entry from another bundle", checkpoint.ErrInclusion, func(b *checkpoint.ProofBundle) { b.Entry = other.Entry }},
		{"proof from another bundle", checkpoint.ErrInclusion, func(b *checkpoint.ProofBundle) { b.Inclusion = other.Inclusion }},
		{"leaf index", checkpoint.ErrInclusion, func(b *checkpoint.ProofBundle) { b.Inclusion.LeafIndex++ }},
		{"negative leaf index", checkpoint.ErrInclusion, func(b *checkpoint.ProofBundle) { b.Inclusion.LeafIndex = -1 }},
		{"proof tree size", checkpoint.ErrInclusion, func(b *checkpoint.ProofBundle) { b.Inclusion.TreeSize++ }},
		{"proof hash", checkpoint.ErrInclusion, func(b *checkpoint.ProofBundle) { b.Inclusion.Hashes[1] = merkle.RootHex(nil) }},

		{"no grants", checkpoint.ErrGrantChain, func(b *checkpoint.ProofBundle) { b.GrantChain = nil }},
		{"missing root grant", checkpoint.ErrGrantChain, func(b *checkpoint.ProofBundle) { b.GrantChain = b.GrantChain[:2] }},
		{"skipped parent", checkpoint.ErrGrantChain, func(b *checkpoint.ProofBundle) {
			b.GrantChain = append(b.GrantChain[:1], b.GrantChain[2])
		}},
		{"trailing grant", checkpoint.ErrGrantChain, func(b *checkpoint.ProofBundle) {
			b.GrantChain = append(b.GrantChain, b.GrantChain[2])
		}},
		{"repeated agent", checkpoint.ErrGrantChain, func(b *checkpoint.ProofBundle) {
			b.GrantChain = append(b.GrantChain[:1], b.GrantChain...)
		}},
		{"chain of another agent", checkpoint.ErrGrantChain, func(b *checkpoint.ProofBundle) { b.GrantChain = b.GrantChain[1:] }},
		{"grant caps edited", checkpoint.ErrGrantChain, func(b *checkpoint.ProofBundle) { b.GrantChain[0].Grant.Caps = nil }},
		{"grant signature", checkpoint.ErrGrantChain, func(b *checkpoint.ProofBundle) {
			b.GrantChain[1].Signature = flip64(t, b.GrantChain[1].Signature)
		}},
		{"grant issued by attacker", checkpoint.ErrGrantChain, func(b *checkpoint.ProofBundle) {
			b.GrantChain[0] = signGrant(b.GrantChain[0].Grant, attacker)
		}},
		{"root swapped for attacker", checkpoint.ErrGrantChain, func(b *checkpoint.ProofBundle) {
			g := b.GrantChain[2].Grant
			g.PublicKey = pub64(attacker)
			b.GrantChain[2] = signGrant(g, attacker)
			b.GrantChain[1] = signGrant(b.GrantChain[1].Grant, attacker)
		}},
		{"caps escalation signed by the parent", checkpoint.ErrGrantChain, func(b *checkpoint.ProofBundle) {
			g := b.GrantChain[0].Grant
			g.Caps = []string{"fs.write", "tool.Bash"}
			b.GrantChain[0] = signGrant(g, f.keys["worker"])
		}},
		{"caps escalation mid chain", checkpoint.ErrGrantChain, func(b *checkpoint.ProofBundle) {
			g := b.GrantChain[1].Grant
			g.Caps = []string{"*"}
			b.GrantChain[1] = signGrant(g, f.root())
		}},

		{"agent granted another key", checkpoint.ErrEntrySignature, func(b *checkpoint.ProofBundle) {
			g := b.GrantChain[0].Grant
			g.PublicKey = pub64(attacker)
			b.GrantChain[0] = signGrant(g, f.keys["worker"])
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := f.bundle(t, 1, sc)
			if err := checkpoint.VerifyProofBundle(b, f.rootPub()); err != nil {
				t.Fatalf("untampered bundle: %v", err)
			}
			c.mutate(&b)
			if err := checkpoint.VerifyProofBundle(b, f.rootPub()); !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}

	b := f.bundle(t, 1, sc)
	if err := checkpoint.VerifyProofBundle(b, pub64(attacker)); !errors.Is(err, checkpoint.ErrCheckpointSignature) {
		t.Errorf("wrong root key: got %v", err)
	}
	for _, k := range []string{"", "AAAA", "not base64!"} {
		if err := checkpoint.VerifyProofBundle(b, k); err == nil {
			t.Errorf("malformed root key %q accepted", k)
		}
	}
}

// a forged entry can be in the ledger before the supervisor checkpoints it.
// inclusion then holds, so the entry's own signature has to be what fails
func TestCheckpointedForgeryIsRejected(t *testing.T) {
	f := newFixture(t, 4)
	f.record(identity.RootID, "GREENLIGHT.md", newKey(t))
	f.record("worker", "real.md", f.keys["worker"])
	f.entries[5].Signature = flip64(t, f.entries[5].Signature)
	sc := f.mint(t)

	for _, seq := range []uint64{5, 6} {
		err := checkpoint.VerifyProofBundle(f.bundle(t, seq, sc), f.rootPub())
		if !errors.Is(err, checkpoint.ErrEntrySignature) {
			t.Errorf("seq %d: got %v", seq, err)
		}
	}
}

// the signed head has to describe the last leaf, even when the root is right
func TestHeadMustMatchLastEntry(t *testing.T) {
	f := newFixture(t, 5)
	b := f.bundle(t, 5, f.mint(t))
	if err := checkpoint.VerifyProofBundle(b, f.rootPub()); err != nil {
		t.Fatal(err)
	}
	cp := b.Checkpoint.Checkpoint
	cp.HeadHash = f.entries[3].Hash()
	b.Checkpoint = checkpoint.Sign(cp, f.root())
	if err := checkpoint.VerifyProofBundle(b, f.rootPub()); !errors.Is(err, checkpoint.ErrInclusion) {
		t.Fatalf("got %v", err)
	}
}

func BenchmarkVerifyProofBundle10000(b *testing.B) {
	f := newFixture(b, 10000)
	// seq 3334 belongs to subworker, so the whole three grant chain is checked
	bundle := f.bundle(b, 3334, f.mint(b))
	if len(bundle.GrantChain) != 3 {
		b.Fatalf("expected a three grant chain, got %d", len(bundle.GrantChain))
	}
	root := f.rootPub()
	b.ReportAllocs()
	for b.Loop() {
		if err := checkpoint.VerifyProofBundle(bundle, root); err != nil {
			b.Fatal(err)
		}
	}
}

// reissue replaces an agent's grant with an edited one signed by its real
// parent, so only the edited term can make a bundle fail
func (f *fixture) reissue(id string, edit func(*identity.Grant)) {
	for i, sg := range f.grants {
		if sg.Grant.AgentID == id {
			g := sg.Grant
			edit(&g)
			issuer := g.ParentID
			if issuer == "" {
				issuer = id
			}
			f.grants[i] = signGrant(g, f.keys[issuer])
		}
	}
}

func (f *fixture) act(a envelope.Action) {
	a.Seq, a.PrevHash = uint64(len(f.entries)+1), envelope.GenesisHash
	if n := len(f.entries); n > 0 {
		a.PrevHash = f.entries[n-1].Hash()
	}
	f.entries = append(f.entries, envelope.Sign(a, f.keys[a.AgentID]))
}

// everything about these bundles is genuine: the supervisor checkpointed an
// entry the agent really signed and had no right to make
func TestBundleRejectsActionOutsideCapability(t *testing.T) {
	cases := []struct {
		name   string
		caps   []string
		action envelope.Action
		want   error
	}{
		{"write without fs.write", []string{"tool.Read"}, envelope.Action{Kind: envelope.KindWrite, Target: "a.md"}, checkpoint.ErrCapabilityDenied},
		{"write inside scope", []string{"fs.write:src/**"}, envelope.Action{Kind: envelope.KindWrite, Target: "src/a.go"}, nil},
		{"write outside scope", []string{"fs.write:src/**"}, envelope.Action{Kind: envelope.KindWrite, Target: "etc/a"}, checkpoint.ErrCapabilityDenied},
		{"traversal out of scope", []string{"fs.write:src/**"}, envelope.Action{Kind: envelope.KindWrite, Target: "src/../etc/a"}, checkpoint.ErrCapabilityDenied},
		{"scoped write with no target", []string{"fs.write:src/**"}, envelope.Action{Kind: envelope.KindWrite}, checkpoint.ErrCapabilityDenied},
		{"granted tool", []string{"tool.Read"}, envelope.Action{Kind: envelope.KindToolCall, Tool: "Read"}, nil},
		{"other tool", []string{"tool.Read"}, envelope.Action{Kind: envelope.KindToolCall, Tool: "Bash"}, checkpoint.ErrCapabilityDenied},
		{"no capability needed", nil, envelope.Action{Kind: envelope.KindToolCall}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t, 0)
			f.issue(t, "agent", identity.RootID, c.caps...)
			c.action.AgentID, c.action.Timestamp = "agent", issuedAt
			f.act(c.action)
			if err := checkpoint.VerifyProofBundle(f.bundle(t, 1, f.mint(t)), f.rootPub()); !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
}

func TestBundleRejectsExpiredGrant(t *testing.T) {
	const at = "2026-08-15T12:00:00Z"
	const before, later = "2026-08-15T11:59:59Z", "2026-08-16T00:00:00Z"
	cases := []struct {
		name    string
		expires map[string]string
		stamp   string
		want    error
	}{
		{"live", map[string]string{"subworker": later, "worker": later, identity.RootID: later}, at, nil},
		{"at the instant of expiry", map[string]string{"subworker": at}, at, nil},
		{"own grant", map[string]string{"subworker": before}, at, checkpoint.ErrGrantExpired},
		{"parent grant", map[string]string{"worker": before}, at, checkpoint.ErrGrantExpired},
		{"child outlives parent", map[string]string{"subworker": later, "worker": before}, at, checkpoint.ErrGrantExpired},
		{"root grant", map[string]string{identity.RootID: before}, at, checkpoint.ErrGrantExpired},
		{"no timestamp", map[string]string{"subworker": later}, "", checkpoint.ErrGrantExpired},
		{"no timestamp, parent expires", map[string]string{"worker": later}, "", checkpoint.ErrGrantExpired},
		{"no timestamp, nothing expires", nil, "", nil},
		{"unreadable timestamp", map[string]string{"subworker": later}, "yesterday", checkpoint.ErrGrantExpired},
		{"unreadable expiry", map[string]string{"worker": "someday"}, at, checkpoint.ErrGrantExpired},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t, 0)
			for id, exp := range c.expires {
				f.reissue(id, func(g *identity.Grant) { g.ExpiresAt = exp })
			}
			f.act(envelope.Action{AgentID: "subworker", Kind: envelope.KindWrite, Target: "a.md", Timestamp: c.stamp})
			if err := checkpoint.VerifyProofBundle(f.bundle(t, 1, f.mint(t)), f.rootPub()); !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
}
