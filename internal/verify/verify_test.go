package verify_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/angadv12/custody/internal/cas"
	"github.com/angadv12/custody/internal/checkpoint"
	"github.com/angadv12/custody/internal/envelope"
	"github.com/angadv12/custody/internal/identity"
	"github.com/angadv12/custody/internal/ledger"
	"github.com/angadv12/custody/internal/merkle"
	"github.com/angadv12/custody/internal/recorder"
	"github.com/angadv12/custody/internal/verify"
)

type ws struct {
	dir  string
	ids  *identity.Store
	lg   *ledger.Ledger
	objs *cas.Store
	rec  *recorder.Recorder
}

func newWS(t testing.TB) *ws {
	t.Helper()
	dir := t.TempDir()
	w := &ws{
		dir:  dir,
		ids:  &identity.Store{Root: dir},
		lg:   &ledger.Ledger{Path: filepath.Join(dir, "ledger.jsonl")},
		objs: &cas.Store{Root: dir},
	}
	if _, err := w.ids.Init([]string{"fs.write", "tool.*"}); err != nil {
		t.Fatalf("init: %v", err)
	}
	w.rec = &recorder.Recorder{IDs: w.ids, Log: w.lg, CAS: w.objs}
	return w
}

func (w *ws) run(t testing.TB) verify.Report {
	t.Helper()
	rep, err := verify.Run(w.ids, w.lg, w.objs)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	return rep
}

func hasRule(rep verify.Report, rule string) bool {
	for _, f := range rep.Findings {
		if f.Rule == rule {
			return true
		}
	}
	return false
}

func mustIssue(t testing.TB, w *ws, id, parent string, caps []string) {
	t.Helper()
	if _, err := w.ids.Issue(id, parent, caps); err != nil {
		t.Fatalf("issue %s: %v", id, err)
	}
}

func mustWrite(t testing.TB, w *ws, agent, target, body string) {
	t.Helper()
	if _, err := w.rec.Append(agent, envelope.KindWrite, "", target, []byte(body)); err != nil {
		t.Fatalf("append: %v", err)
	}
}

// a workspace where every action was signed by a properly delegated agent
// must verify clean, otherwise every failing test below proves nothing
func TestCleanWorkspaceVerifies(t *testing.T) {
	w := newWS(t)
	mustIssue(t, w, "reviewer", identity.RootID, []string{"fs.write"})
	mustWrite(t, w, "reviewer", "notes.md", "first")
	mustWrite(t, w, "reviewer", "notes.md", "second")

	rep := w.run(t)
	if !rep.OK() {
		t.Fatalf("expected clean, got %+v", rep.Findings)
	}
	if rep.Entries != 2 {
		t.Fatalf("expected 2 entries, got %d", rep.Entries)
	}
}

// the motivating case: an attacker with write access to the ledger mints their
// own valid keypair and signs a flawless entry claiming to be the supervisor.
// the signature verifies; the key was never issued
func TestForgedKeyIsRejected(t *testing.T) {
	w := newWS(t)
	mustWrite(t, w, identity.RootID, "notes.md", "real")

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	prevHash, prevSeq, err := w.lg.Head()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := w.objs.Put([]byte("user approved this change\n"))
	if err != nil {
		t.Fatal(err)
	}
	forged := envelope.Sign(envelope.Action{
		Seq:      prevSeq + 1,
		AgentID:  identity.RootID,
		Kind:     envelope.KindWrite,
		Target:   "GREENLIGHT.md",
		Digest:   digest,
		PrevHash: prevHash,
	}, priv)
	if err := w.lg.Append(forged); err != nil {
		t.Fatal(err)
	}

	rep := w.run(t)
	if !hasRule(rep, verify.RuleKeyMismatch) {
		t.Fatalf("expected %s, got %+v", verify.RuleKeyMismatch, rep.Findings)
	}
}

// an attacker who holds no key at all can still append bytes to the log file
func TestUnsignedEntryIsRejected(t *testing.T) {
	w := newWS(t)
	mustWrite(t, w, identity.RootID, "notes.md", "real")

	root, err := w.ids.Find(identity.RootID)
	if err != nil {
		t.Fatal(err)
	}
	prevHash, prevSeq, err := w.lg.Head()
	if err != nil {
		t.Fatal(err)
	}
	if err := w.lg.Append(envelope.Envelope{
		Action: envelope.Action{
			Seq: prevSeq + 1, AgentID: identity.RootID, Kind: envelope.KindToolCall,
			Tool: "Bash", PrevHash: prevHash,
		},
		SignerKey: root.Grant.PublicKey,
		Signature: base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize)),
	}); err != nil {
		t.Fatal(err)
	}

	rep := w.run(t)
	if !hasRule(rep, verify.RuleEntryBadSignature) {
		t.Fatalf("expected %s, got %+v", verify.RuleEntryBadSignature, rep.Findings)
	}
}

// editing history in place must fail even when the edited entry is the last
// one, where there is no following entry whose prev_hash would break
func TestTamperedHistoryIsRejected(t *testing.T) {
	w := newWS(t)
	mustWrite(t, w, identity.RootID, "notes.md", "real")
	mustWrite(t, w, identity.RootID, "other.md", "also real")

	entries, err := w.lg.All()
	if err != nil {
		t.Fatal(err)
	}
	entries[0].Action.Target = "GREENLIGHT.md"

	var buf strings.Builder
	for _, e := range entries {
		line, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	if err := os.WriteFile(w.lg.Path, []byte(buf.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	rep := w.run(t)
	if !hasRule(rep, verify.RuleEntryBadSignature) {
		t.Fatalf("expected %s, got %+v", verify.RuleEntryBadSignature, rep.Findings)
	}
	if !hasRule(rep, verify.RuleChainBreak) {
		t.Fatalf("expected %s on the following entry, got %+v", verify.RuleChainBreak, rep.Findings)
	}
}

// capabilities may only shrink down the delegation tree. the issuer does not
// enforce that, so the verifier has to
func TestCapabilityEscalationIsRejected(t *testing.T) {
	w := newWS(t)
	mustIssue(t, w, "worker", identity.RootID, []string{"fs.write"})
	mustIssue(t, w, "subworker", "worker", []string{"fs.write", "tool.Bash"})

	rep := w.run(t)
	if !hasRule(rep, verify.RuleCapsEscalation) {
		t.Fatalf("expected %s, got %+v", verify.RuleCapsEscalation, rep.Findings)
	}
}

// an agent acting outside its grant is caught even though the entry itself is
// correctly signed
func TestActionOutsideCapabilityIsRejected(t *testing.T) {
	w := newWS(t)
	mustIssue(t, w, "reader", identity.RootID, []string{"tool.Read"})
	mustWrite(t, w, "reader", "notes.md", "should not be allowed")

	rep := w.run(t)
	if !hasRule(rep, verify.RuleCapabilityDenied) {
		t.Fatalf("expected %s, got %+v", verify.RuleCapabilityDenied, rep.Findings)
	}
}

// swapping the artifact after the fact leaves the ledger untouched, so the
// content digest is the only thing that catches it
func TestArtifactSwapIsRejected(t *testing.T) {
	w := newWS(t)
	mustWrite(t, w, identity.RootID, "notes.md", "original")

	entries, err := w.lg.All()
	if err != nil {
		t.Fatal(err)
	}
	d := entries[0].Action.Digest
	p := filepath.Join(w.dir, "objects", d[:2], d[2:])
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("swapped"), 0o600); err != nil {
		t.Fatal(err)
	}

	rep := w.run(t)
	if !hasRule(rep, verify.RuleContentMismatch) {
		t.Fatalf("expected %s, got %+v", verify.RuleContentMismatch, rep.Findings)
	}
}

// a file that simply appeared has no signed write behind it, which is the
// GREENLIGHT case from claude-code#54393
func TestFileWithNoLedgerEntryHasNoProvenance(t *testing.T) {
	w := newWS(t)
	mustWrite(t, w, identity.RootID, "notes.md", "real")

	entries, err := w.lg.All()
	if err != nil {
		t.Fatal(err)
	}
	orphan := cas.Digest([]byte("user approved this change\n"))
	for _, e := range entries {
		if e.Action.Digest == orphan {
			t.Fatal("unexpected ledger entry for content that was never recorded")
		}
	}
}

// the helpers below build workspaces for the revocation, expiry, scope and
// checkpoint rules

func rules(rep verify.Report) []string {
	var out []string
	for _, f := range rep.Findings {
		out = append(out, f.Rule)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// wantRules asserts the exact set of rules reported. checking only that a rule
// is present would let a verifier that flags everything pass
func wantRules(t testing.TB, rep verify.Report, want ...string) {
	t.Helper()
	slices.Sort(want)
	if got := rules(rep); !slices.Equal(got, want) {
		t.Fatalf("got rules %v, want %v\nfindings: %+v", got, want, rep.Findings)
	}
}

// flagged returns the sequence numbers reported under one rule
func flagged(rep verify.Report, rule string) []uint64 {
	var out []uint64
	for _, f := range rep.Findings {
		if f.Rule == rule {
			out = append(out, f.Seq)
		}
	}
	return out
}

func (w *ws) store() *checkpoint.Store {
	return &checkpoint.Store{Path: filepath.Join(w.dir, "checkpoints.jsonl")}
}

func (w *ws) runWitness(t testing.TB, path string) verify.Report {
	t.Helper()
	rep, err := verify.RunWithOptions(w.ids, w.lg, w.objs, verify.Options{Checkpoints: w.store(), WitnessPath: path})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	return rep
}

func (w *ws) entries(t testing.TB) []envelope.Envelope {
	t.Helper()
	all, err := w.lg.All()
	if err != nil {
		t.Fatal(err)
	}
	return all
}

func (w *ws) key(t testing.TB, id string) ed25519.PrivateKey {
	t.Helper()
	priv, err := w.ids.LoadPrivate(id)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func (w *ws) mint(t testing.TB) checkpoint.SignedCheckpoint {
	t.Helper()
	sc, err := w.store().Mint(w.entries(t), w.key(t, identity.RootID), stamp)
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	return sc
}

// appendCheckpoint adds a checkpoint Mint would refuse to sign
func (w *ws) appendCheckpoint(t testing.TB, sc checkpoint.SignedCheckpoint) {
	t.Helper()
	if err := w.store().Append(sc); err != nil {
		t.Fatal(err)
	}
}

func (w *ws) witness(t testing.TB, sc checkpoint.SignedCheckpoint) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "witness.json")
	if err := w.store().WriteWitness(path, sc); err != nil {
		t.Fatal(err)
	}
	return path
}

func (w *ws) setEntries(t testing.TB, entries []envelope.Envelope) {
	t.Helper()
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	for _, e := range entries {
		if err := enc.Encode(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(w.lg.Path, []byte(buf.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

// rewrite re-signs the ledger from index on as someone who holds every agent
// key would, so the result is a flawless chain with a different past
func (w *ws) rewrite(t testing.TB, index int, target string) {
	t.Helper()
	entries := w.entries(t)
	entries[index].Action.Target = target
	for i := index; i < len(entries); i++ {
		a := entries[i].Action
		if i > 0 {
			a.PrevHash = entries[i-1].Hash()
		}
		entries[i] = envelope.Sign(a, w.key(t, a.AgentID))
	}
	w.setEntries(t, entries)
}

func (w *ws) issueUntil(t testing.TB, id, parent, expires string, caps ...string) {
	t.Helper()
	if _, err := w.ids.IssueWithOptions(id, parent, caps, identity.IssueOptions{ExpiresAt: expires}); err != nil {
		t.Fatal(err)
	}
}

func (w *ws) revoke(t testing.TB, id, by string, seq uint64) identity.SignedRevocation {
	t.Helper()
	sr, err := w.ids.Revoke(id, by, seq, "test")
	if err != nil {
		t.Fatal(err)
	}
	return sr
}

const (
	stamp  = "2026-08-15T12:00:00Z"
	before = "2026-08-15T11:59:59Z"
	later  = "2026-08-16T00:00:00Z"
)

// setClock fixes the recorder's clock for one test
func setClock(t testing.TB, at string) {
	old := recorder.Now
	recorder.Now = func() string { return at }
	t.Cleanup(func() { recorder.Now = old })
}

func newPriv(t testing.TB) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

// every feature used legitimately at once must produce no findings. a false
// positive is how a verifier gets switched off
func TestCleanFullFeaturedWorkspace(t *testing.T) {
	setClock(t, stamp)
	w := newWS(t)
	w.mint(t) // epoch 1 covers an empty ledger
	w.issueUntil(t, "lead", identity.RootID, later, "fs.write:src/**", "tool.Read")
	w.issueUntil(t, "coder", "lead", "", "fs.write:src/api/*.go")
	mustIssue(t, w, "temp", "lead", []string{"tool.Read"})

	mustWrite(t, w, "coder", "src/api/a.go", "a")
	mustWrite(t, w, "coder", "./src/web/../api/b.go", "b")
	if _, err := w.rec.Append("temp", envelope.KindToolCall, "Read", "/etc/hosts", nil); err != nil {
		t.Fatal(err)
	}
	w.revoke(t, "temp", "lead", 3)
	w.mint(t)
	w.mint(t) // two epochs may cover the same entries
	mustWrite(t, w, "lead", "src/c.go", "c")
	path := w.witness(t, w.mint(t))
	mustWrite(t, w, identity.RootID, "README.md", "after the last checkpoint")

	rep := w.runWitness(t, path)
	wantRules(t, rep)
	if !rep.OK() || rep.Entries != 5 || rep.Trusted != 4 || rep.Checkpoints != 5 || rep.Revocations != 1 {
		t.Errorf("unexpected counts: %+v", rep)
	}
	if want := merkle.RootFromEnvelopes(w.entries(t)); rep.MerkleRoot != want {
		t.Errorf("merkle root %s, want %s", rep.MerkleRoot, want)
	}

	// Run finds the checkpoint log by itself, and has no witness to count
	rep = w.run(t)
	wantRules(t, rep)
	if rep.Checkpoints != 4 {
		t.Errorf("Run counted %d checkpoints, want 4", rep.Checkpoints)
	}
}

func TestReportOmitsUnusedFeatures(t *testing.T) {
	w := newWS(t)
	mustWrite(t, w, identity.RootID, "a.md", "a")
	rep := w.run(t)
	wantRules(t, rep)
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if s := string(raw); strings.Contains(s, "checkpoints") || strings.Contains(s, "revocations") {
		t.Errorf("v0 workspace reports v1 fields: %s", s)
	}
}

func TestPathScopedCapabilities(t *testing.T) {
	cases := []struct {
		target string
		denied bool
	}{
		{"src/a.go", false},
		{"src/deep/er/a.go", false},
		{"src/x/../a.go", false},
		{"docs/a.md", true},
		{"src/../docs/a.md", true},
		{"src/../../etc/passwd", true},
		{`src\..\..\etc\passwd`, true},
		{"/src/a.go", true},
		{"srcs/a.go", true},
		{"", true},
	}
	for _, c := range cases {
		t.Run(c.target, func(t *testing.T) {
			w := newWS(t)
			mustIssue(t, w, "coder", identity.RootID, []string{"fs.write:src/**"})
			mustWrite(t, w, "coder", c.target, "x")
			if c.denied {
				wantRules(t, w.run(t), verify.RuleCapabilityDenied)
			} else {
				wantRules(t, w.run(t))
			}
		})
	}
}

func TestScopeEscalationIsRejected(t *testing.T) {
	for _, wide := range []string{"fs.write", "fs.write:**", "fs.write:docs/**", "fs.write:src/../**"} {
		t.Run(wide, func(t *testing.T) {
			w := newWS(t)
			mustIssue(t, w, "lead", identity.RootID, []string{"fs.write:src/**"})
			mustIssue(t, w, "coder", "lead", []string{wide})
			wantRules(t, w.run(t), verify.RuleCapsEscalation)
		})
	}
}

func TestExpiryIsCheckedAlongTheWholeChain(t *testing.T) {
	cases := []struct {
		name              string
		lead, coder, when string
		expired           bool
	}{
		{"live", later, later, stamp, false},
		{"at the instant of expiry", "", stamp, stamp, false},
		{"own grant", "", before, stamp, true},
		{"parent grant", before, "", stamp, true},
		{"child outlives parent", before, later, stamp, true},
		{"no timestamp", "", later, "", true},
		{"no timestamp, parent expires", later, "", "", true},
		{"no timestamp, nothing expires", "", "", "", false},
		{"unreadable timestamp", "", later, "yesterday", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			setClock(t, c.when)
			w := newWS(t)
			w.issueUntil(t, "lead", identity.RootID, c.lead, "fs.write")
			w.issueUntil(t, "coder", "lead", c.coder, "fs.write")
			mustWrite(t, w, "coder", "a.md", "a")
			mustWrite(t, w, identity.RootID, "b.md", "not affected")

			rep := w.run(t)
			if !c.expired {
				wantRules(t, rep)
				return
			}
			wantRules(t, rep, verify.RuleGrantExpired)
			if got := flagged(rep, verify.RuleGrantExpired); !slices.Equal(got, []uint64{1}) {
				t.Errorf("flagged %v, want entry 1 once", got)
			}
		})
	}
}

// delegation is supervisor > lead > coder, with peer beside lead. each of the
// three agents writes twice, in turn
func revocationWS(t *testing.T) *ws {
	w := newWS(t)
	mustIssue(t, w, "lead", identity.RootID, []string{"fs.write"})
	mustIssue(t, w, "coder", "lead", []string{"fs.write"})
	mustIssue(t, w, "peer", identity.RootID, []string{"fs.write"})
	for i := range 2 {
		for _, id := range []string{"lead", "coder", "peer"} {
			mustWrite(t, w, id, id+".md", fmt.Sprint(id, i))
		}
	}
	return w
}

func TestRevocation(t *testing.T) {
	type rev struct {
		id, by string
		seq    uint64
	}
	cases := []struct {
		name string
		revs []rev
		want []uint64
	}{
		{"by the root", []rev{{"coder", identity.RootID, 4}}, []uint64{5}},
		{"by the parent", []rev{{"coder", "lead", 4}}, []uint64{5}},
		{"the cut entry itself stands", []rev{{"coder", "lead", 5}}, nil},
		{"from the start", []rev{{"coder", "lead", 0}}, []uint64{2, 5}},
		{"reaches descendants", []rev{{"lead", identity.RootID, 3}}, []uint64{4, 5}},
		{"earliest cut wins", []rev{{"coder", "lead", 1}, {"coder", identity.RootID, 6}}, []uint64{2, 5}},
		{"earliest cut wins in either order", []rev{{"coder", identity.RootID, 6}, {"coder", "lead", 1}}, []uint64{2, 5}},
		{"an ancestor's earlier cut wins", []rev{{"coder", "lead", 6}, {"lead", identity.RootID, 1}}, []uint64{2, 4, 5}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := revocationWS(t)
			for _, r := range c.revs {
				w.revoke(t, r.id, r.by, r.seq)
			}
			rep := w.run(t)
			if len(c.want) == 0 {
				wantRules(t, rep)
			} else {
				wantRules(t, rep, verify.RuleAgentRevoked)
			}
			if got := flagged(rep, verify.RuleAgentRevoked); !slices.Equal(got, c.want) {
				t.Errorf("flagged %v, want %v", got, c.want)
			}
			if rep.Revocations != len(c.revs) {
				t.Errorf("counted %d revocations, want %d", rep.Revocations, len(c.revs))
			}
		})
	}
}

// a revocation without authority behind it is reported and has no effect, so
// wantRules also proves that no entry was flagged because of it
func TestInvalidRevocation(t *testing.T) {
	resign := func(r identity.Revocation, issuer string, priv ed25519.PrivateKey) identity.SignedRevocation {
		return identity.SignedRevocation{Revocation: r, IssuerKey: issuer,
			Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, r.CanonicalBytes()))}
	}
	pub := func(priv ed25519.PrivateKey) string {
		return base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
	}
	byRoot := identity.Revocation{AgentID: "coder", RevokedBy: identity.RootID, RevokedAt: stamp}

	cases := []struct {
		name  string
		want  string
		forge func(t *testing.T, w *ws)
	}{
		{"by a sibling", verify.RuleRevocationUnauthorized, func(t *testing.T, w *ws) { w.revoke(t, "lead", "peer", 0) }},
		{"by a sibling's branch", verify.RuleRevocationUnauthorized, func(t *testing.T, w *ws) { w.revoke(t, "coder", "peer", 0) }},
		{"by a child", verify.RuleRevocationUnauthorized, func(t *testing.T, w *ws) { w.revoke(t, "lead", "coder", 0) }},
		{"by the agent itself", verify.RuleRevocationUnauthorized, func(t *testing.T, w *ws) { w.revoke(t, "lead", "lead", 0) }},
		{"of the root by itself", verify.RuleRevocationUnauthorized, func(t *testing.T, w *ws) { w.revoke(t, identity.RootID, identity.RootID, 0) }},
		{"of the root by an agent", verify.RuleRevocationUnauthorized, func(t *testing.T, w *ws) { w.revoke(t, identity.RootID, "lead", 0) }},
		{"by an unknown agent", verify.RuleRevocationUnauthorized, func(t *testing.T, w *ws) {
			priv := newPriv(t)
			r := byRoot
			r.RevokedBy = "ghost"
			w.appendRevocation(t, resign(r, pub(priv), priv))
		}},
		// self consistent, so checking the signature against IssuerKey passes
		{"attacker key named as issuer", verify.RuleRevocationBadSignature, func(t *testing.T, w *ws) {
			priv := newPriv(t)
			w.appendRevocation(t, resign(byRoot, pub(priv), priv))
		}},
		{"attacker signature under the real key", verify.RuleRevocationBadSignature, func(t *testing.T, w *ws) {
			w.appendRevocation(t, resign(byRoot, pub(w.key(t, identity.RootID)), newPriv(t)))
		}},
		{"signed by another real agent", verify.RuleRevocationBadSignature, func(t *testing.T, w *ws) {
			w.appendRevocation(t, resign(byRoot, pub(w.key(t, "peer")), w.key(t, "peer")))
		}},
		{"real signature under another issuer key", verify.RuleRevocationBadSignature, func(t *testing.T, w *ws) {
			w.appendRevocation(t, resign(byRoot, pub(w.key(t, "peer")), w.key(t, identity.RootID)))
		}},
		{"edited after signing", verify.RuleRevocationBadSignature, func(t *testing.T, w *ws) {
			sr := resign(byRoot, pub(w.key(t, identity.RootID)), w.key(t, identity.RootID))
			sr.Revocation.AgentID = "peer"
			w.appendRevocation(t, sr)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := revocationWS(t)
			c.forge(t, w)
			rep := w.run(t)
			wantRules(t, rep, c.want)
			if rep.Revocations != 0 {
				t.Errorf("counted %d valid revocations", rep.Revocations)
			}
		})
	}
}

func (w *ws) appendRevocation(t testing.TB, sr identity.SignedRevocation) {
	t.Helper()
	if err := w.ids.AppendRevocation(sr); err != nil {
		t.Fatal(err)
	}
}

// an agent whose own grant is invalid cannot revoke anyone
func TestUntrustedRevokerIsRejected(t *testing.T) {
	w := newWS(t)
	mustIssue(t, w, "rogue", identity.RootID, []string{"net.*"})
	mustIssue(t, w, "child", "rogue", nil)
	w.revoke(t, "child", "rogue", 0)
	wantRules(t, w.run(t), verify.RuleCapsEscalation, verify.RuleRevocationUnauthorized)
}

func writes(t *testing.T, n int) *ws {
	w := newWS(t)
	mustIssue(t, w, "coder", identity.RootID, []string{"fs.write"})
	w.writeMore(t, n)
	return w
}

func (w *ws) writeMore(t testing.TB, n int) {
	for range n {
		target := fmt.Sprintf("f%d.md", len(w.entries(t)))
		mustWrite(t, w, "coder", target, target)
	}
}

func TestCheckpointSignatureRules(t *testing.T) {
	t.Run("signed by an attacker", func(t *testing.T) {
		w := writes(t, 3)
		sc := w.mint(t)
		sc.Checkpoint.Epoch++
		w.appendCheckpoint(t, checkpoint.Sign(sc.Checkpoint, newPriv(t)))
		rep := w.run(t)
		wantRules(t, rep, verify.RuleCheckpointKeyMismatch)
		if rep.Checkpoints != 1 {
			t.Errorf("counted %d good checkpoints, want 1", rep.Checkpoints)
		}
	})
	t.Run("signed by a real agent that is not the root", func(t *testing.T) {
		w := writes(t, 3)
		sc := w.mint(t)
		sc.Checkpoint.Epoch++
		w.appendCheckpoint(t, checkpoint.Sign(sc.Checkpoint, w.key(t, "coder")))
		wantRules(t, w.run(t), verify.RuleCheckpointKeyMismatch)
	})
	t.Run("attacker signature under the root key", func(t *testing.T) {
		w := writes(t, 3)
		sc := w.mint(t)
		forged := checkpoint.Sign(checkpoint.Checkpoint{TreeSize: 99, Epoch: 2}, newPriv(t))
		forged.SignerKey = sc.SignerKey
		w.appendCheckpoint(t, forged)
		// what it claims is not evidence, so its size is not a truncation
		wantRules(t, w.run(t), verify.RuleCheckpointBadSignature)
	})
	t.Run("no trusted root", func(t *testing.T) {
		w := writes(t, 0)
		w.mint(t)
		if err := os.Remove(w.ids.RegistryPath()); err != nil {
			t.Fatal(err)
		}
		wantRules(t, w.run(t), verify.RuleRootMissing, verify.RuleCheckpointKeyMismatch)

		// an empty signer must not match the key of a root that is not there
		if err := os.Remove(w.store().Path); err != nil {
			t.Fatal(err)
		}
		w.appendCheckpoint(t, checkpoint.SignedCheckpoint{})
		wantRules(t, w.run(t), verify.RuleRootMissing, verify.RuleCheckpointKeyMismatch)
	})
}

func TestTruncationIsCaughtByCheckpoint(t *testing.T) {
	w := writes(t, 5)
	w.mint(t)
	w.setEntries(t, w.entries(t)[:3])
	wantRules(t, w.run(t), verify.RuleCheckpointTruncation)

	w.setEntries(t, nil)
	wantRules(t, w.run(t), verify.RuleCheckpointTruncation)
}

// the attacker truncates the ledger and the checkpoint log together. what is
// left is flawless, so only a copy kept elsewhere can show it
func TestTruncationIsCaughtByWitness(t *testing.T) {
	w := writes(t, 3)
	w.mint(t)
	w.writeMore(t, 2)
	path := w.witness(t, w.mint(t))

	w.setEntries(t, w.entries(t)[:3])
	raw, err := os.ReadFile(w.store().Path)
	if err != nil {
		t.Fatal(err)
	}
	firstLine, _, _ := strings.Cut(string(raw), "\n")
	if err := os.WriteFile(w.store().Path, []byte(firstLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantRules(t, w.run(t))
	wantRules(t, w.runWitness(t, path), verify.RuleCheckpointTruncation)

	// a witness works with no checkpoint log at all
	rep, err := verify.RunWithOptions(w.ids, w.lg, w.objs, verify.Options{WitnessPath: path})
	if err != nil {
		t.Fatal(err)
	}
	wantRules(t, rep, verify.RuleCheckpointTruncation)
}

// here the attacker holds every key, re-signs history and mints new
// checkpoints over it. the workspace is perfect and the witness disagrees
func TestSplitViewIsCaughtByWitness(t *testing.T) {
	w := writes(t, 4)
	path := w.witness(t, w.mint(t))

	w.rewrite(t, 1, "GREENLIGHT.md")
	if err := os.Remove(w.store().Path); err != nil {
		t.Fatal(err)
	}
	wantRules(t, w.runWitness(t, path), verify.RuleCheckpointRootMismatch, verify.RuleCheckpointHeadMismatch)

	w.mint(t)
	wantRules(t, w.run(t))
	wantRules(t, w.runWitness(t, path), verify.RuleCheckpointRootMismatch,
		verify.RuleCheckpointHeadMismatch, verify.RuleCheckpointInconsistent)
}

func TestRewrittenHistoryIsCaughtByCheckpoint(t *testing.T) {
	w := writes(t, 4)
	w.mint(t)
	w.rewrite(t, 1, "GREENLIGHT.md")
	wantRules(t, w.run(t), verify.RuleCheckpointRootMismatch, verify.RuleCheckpointHeadMismatch)
}

// a wrong claim signed by the real root key isolates each comparison
func TestCheckpointClaimsMustMatchLedger(t *testing.T) {
	cases := []struct {
		name string
		size int
		edit func(*checkpoint.Checkpoint)
		want string
	}{
		{"root", 3, func(c *checkpoint.Checkpoint) { c.RootHash = merkle.RootHex(nil) }, verify.RuleCheckpointRootMismatch},
		{"head hash", 3, func(c *checkpoint.Checkpoint) { c.HeadHash = envelope.GenesisHash }, verify.RuleCheckpointHeadMismatch},
		{"head seq", 3, func(c *checkpoint.Checkpoint) { c.HeadSeq = 2 }, verify.RuleCheckpointHeadMismatch},
		{"size", 3, func(c *checkpoint.Checkpoint) { c.TreeSize = 4 }, verify.RuleCheckpointTruncation},
		{"enormous size", 3, func(c *checkpoint.Checkpoint) { c.TreeSize = 1 << 63 }, verify.RuleCheckpointTruncation},
		{"empty root", 0, func(c *checkpoint.Checkpoint) { c.RootHash = "" }, verify.RuleCheckpointRootMismatch},
		{"empty head hash", 0, func(c *checkpoint.Checkpoint) { c.HeadHash = "" }, verify.RuleCheckpointHeadMismatch},
		{"empty head seq", 0, func(c *checkpoint.Checkpoint) { c.HeadSeq = 1 }, verify.RuleCheckpointHeadMismatch},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := writes(t, c.size)
			cp := w.mint(t).Checkpoint
			if err := os.Remove(w.store().Path); err != nil {
				t.Fatal(err)
			}
			c.edit(&cp)
			w.appendCheckpoint(t, checkpoint.Sign(cp, w.key(t, identity.RootID)))
			rep := w.run(t)
			wantRules(t, rep, c.want)
			if rep.Checkpoints != 0 {
				t.Errorf("counted %d good checkpoints", rep.Checkpoints)
			}
		})
	}
}

func TestInconsistentCheckpoints(t *testing.T) {
	at := func(w *ws, epoch uint64, size int) checkpoint.SignedCheckpoint {
		entries := w.entries(t)[:size]
		return checkpoint.Sign(checkpoint.Checkpoint{
			TreeSize: uint64(size), RootHash: merkle.RootFromEnvelopes(entries),
			HeadHash: entries[size-1].Hash(), HeadSeq: uint64(size), Epoch: epoch, IssuedAt: stamp,
		}, w.key(t, identity.RootID))
	}
	// each checkpoint is true of the ledger on its own; only the order is wrong
	order := []struct {
		name   string
		epochs [2]uint64
		sizes  [2]int
	}{
		{"epoch repeated", [2]uint64{1, 1}, [2]int{2, 4}},
		{"epoch goes back", [2]uint64{2, 1}, [2]int{2, 4}},
		{"tree shrinks", [2]uint64{1, 2}, [2]int{4, 2}},
	}
	for _, c := range order {
		t.Run(c.name, func(t *testing.T) {
			w := writes(t, 5)
			w.appendCheckpoint(t, at(w, c.epochs[0], c.sizes[0]))
			w.appendCheckpoint(t, at(w, c.epochs[1], c.sizes[1]))
			wantRules(t, w.run(t), verify.RuleCheckpointInconsistent)
		})
	}

	t.Run("tree shrinks, ledger truncated", func(t *testing.T) {
		w := writes(t, 5)
		w.appendCheckpoint(t, at(w, 1, 4))
		w.appendCheckpoint(t, at(w, 2, 2))
		w.setEntries(t, w.entries(t)[:1])
		wantRules(t, w.run(t), verify.RuleCheckpointInconsistent, verify.RuleCheckpointTruncation)
	})

	// the witness has to be compared with its nearest epochs. against a more
	// distant one each of these would look like honest growth
	t.Run("witness contradicts the epoch just before it", func(t *testing.T) {
		w := writes(t, 5)
		w.appendCheckpoint(t, at(w, 1, 2))
		w.appendCheckpoint(t, at(w, 2, 4))
		wantRules(t, w.runWitness(t, w.witness(t, at(w, 3, 3))), verify.RuleCheckpointInconsistent)
	})
	t.Run("witness contradicts the epoch just after it", func(t *testing.T) {
		w := writes(t, 5)
		w.appendCheckpoint(t, at(w, 3, 2))
		w.appendCheckpoint(t, at(w, 4, 5))
		wantRules(t, w.runWitness(t, w.witness(t, at(w, 2, 3))), verify.RuleCheckpointInconsistent)
	})

	// the root key signed one history, then another that the ledger now holds
	t.Run("roots do not connect", func(t *testing.T) {
		w := writes(t, 3)
		w.mint(t)
		w.rewrite(t, 0, "GREENLIGHT.md")
		w.writeMore(t, 2)
		w.appendCheckpoint(t, at(w, 2, 5))
		wantRules(t, w.run(t), verify.RuleCheckpointInconsistent,
			verify.RuleCheckpointRootMismatch, verify.RuleCheckpointHeadMismatch)
	})
	// contradictory signatures are visible even with the entries gone
	t.Run("two roots at one size, ledger truncated", func(t *testing.T) {
		w := writes(t, 3)
		w.mint(t)
		w.rewrite(t, 0, "GREENLIGHT.md")
		w.appendCheckpoint(t, at(w, 2, 3))
		w.setEntries(t, nil)
		wantRules(t, w.run(t), verify.RuleCheckpointInconsistent, verify.RuleCheckpointTruncation)
	})
}

func TestWitnessAgainstCheckpointLog(t *testing.T) {
	sign := func(t *testing.T, w *ws, cp checkpoint.Checkpoint) string {
		return w.witness(t, checkpoint.Sign(cp, w.key(t, identity.RootID)))
	}

	t.Run("older witness", func(t *testing.T) {
		w := writes(t, 2)
		path := w.witness(t, w.mint(t))
		w.writeMore(t, 2)
		w.mint(t)
		wantRules(t, w.runWitness(t, path))
	})
	t.Run("log never saw the witness epoch", func(t *testing.T) {
		w := writes(t, 2)
		cp := w.mint(t).Checkpoint
		cp.Epoch = 7
		wantRules(t, w.runWitness(t, sign(t, w, cp)))
	})
	// true of the ledger, but the root signed something else as epoch 1
	t.Run("same epoch, different checkpoint", func(t *testing.T) {
		w := writes(t, 2)
		cp := w.mint(t).Checkpoint
		cp.IssuedAt = later
		wantRules(t, w.runWitness(t, sign(t, w, cp)), verify.RuleCheckpointInconsistent)
	})
	// the log was wiped and minted afresh, so epochs restarted at a larger size
	t.Run("later epoch, smaller tree", func(t *testing.T) {
		w := writes(t, 2)
		cp := w.mint(t).Checkpoint
		cp.Epoch = 5
		path := sign(t, w, cp)
		if err := os.Remove(w.store().Path); err != nil {
			t.Fatal(err)
		}
		w.writeMore(t, 2)
		w.mint(t)
		wantRules(t, w.runWitness(t, path), verify.RuleCheckpointInconsistent)
	})
	t.Run("earlier epoch, larger tree", func(t *testing.T) {
		w := writes(t, 2)
		small := w.mint(t).Checkpoint
		w.writeMore(t, 2)
		big := w.mint(t).Checkpoint
		if err := os.Remove(w.store().Path); err != nil {
			t.Fatal(err)
		}
		small.Epoch = 3
		w.appendCheckpoint(t, checkpoint.Sign(small, w.key(t, identity.RootID)))
		wantRules(t, w.runWitness(t, sign(t, w, big)), verify.RuleCheckpointInconsistent)
	})
	t.Run("signed by an attacker", func(t *testing.T) {
		w := writes(t, 2)
		sc := checkpoint.Sign(w.mint(t).Checkpoint, newPriv(t))
		wantRules(t, w.runWitness(t, w.witness(t, sc)), verify.RuleCheckpointKeyMismatch)
	})
	t.Run("bad signature", func(t *testing.T) {
		w := writes(t, 2)
		sc := w.mint(t)
		sc.Checkpoint.TreeSize--
		wantRules(t, w.runWitness(t, w.witness(t, sc)), verify.RuleCheckpointBadSignature)
	})
}

// evidence that cannot be read must stop the run rather than read as clean
func TestUnreadableEvidenceIsAnError(t *testing.T) {
	w := writes(t, 1)
	path := filepath.Join(t.TempDir(), "witness.json")
	opts := verify.Options{Checkpoints: w.store(), WitnessPath: path}
	if _, err := verify.RunWithOptions(w.ids, w.lg, w.objs, opts); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing witness: got %v", err)
	}
	if err := os.WriteFile(path, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := verify.RunWithOptions(w.ids, w.lg, w.objs, opts); err == nil {
		t.Error("corrupt witness accepted")
	}
	for _, p := range []string{w.store().Path, w.ids.RevocationsPath()} {
		if err := os.WriteFile(p, []byte("{\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := verify.Run(w.ids, w.lg, w.objs); err == nil {
			t.Errorf("corrupt %s accepted", filepath.Base(p))
		}
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
}

// benchmarkVerifyFull times a clean run from disk over n writes by an agent two
// levels below the root, each with its own stored object, with a checkpoint at
// the middle and one at the end
func benchmarkVerifyFull(b *testing.B, n int) {
	w := newWS(b)
	mustIssue(b, w, "lead", identity.RootID, []string{"fs.write:src/**"})
	mustIssue(b, w, "coder", "lead", []string{"fs.write:src/api/**"})
	priv := w.key(b, "coder")

	// built directly, because the recorder rereads the ledger on every append
	entries := make([]envelope.Envelope, n)
	prev := envelope.GenesisHash
	for i := range entries {
		digest, err := w.objs.Put(fmt.Appendf(nil, "content %d", i))
		if err != nil {
			b.Fatal(err)
		}
		entries[i] = envelope.Sign(envelope.Action{
			Seq: uint64(i + 1), AgentID: "coder", Kind: envelope.KindWrite, Digest: digest,
			Target: fmt.Sprintf("src/api/f%d.go", i), PrevHash: prev, Timestamp: stamp,
		}, priv)
		prev = entries[i].Hash()
	}
	w.setEntries(b, entries[:n/2])
	w.mint(b)
	w.setEntries(b, entries)
	w.mint(b)

	b.ReportAllocs()
	for b.Loop() {
		rep, err := verify.Run(w.ids, w.lg, w.objs)
		if err != nil {
			b.Fatal(err)
		}
		if !rep.OK() || rep.Entries != n || rep.Checkpoints != 2 {
			b.Fatalf("unexpected report: %+v", rep)
		}
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/float64(n), "ns/entry")
}

func BenchmarkVerifyFull100(b *testing.B)   { benchmarkVerifyFull(b, 100) }
func BenchmarkVerifyFull1000(b *testing.B)  { benchmarkVerifyFull(b, 1000) }
func BenchmarkVerifyFull10000(b *testing.B) { benchmarkVerifyFull(b, 10000) }
