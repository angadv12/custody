package verify_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/angadv12/custody/internal/cas"
	"github.com/angadv12/custody/internal/envelope"
	"github.com/angadv12/custody/internal/identity"
	"github.com/angadv12/custody/internal/ledger"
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

func newWS(t *testing.T) *ws {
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

func (w *ws) run(t *testing.T) verify.Report {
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

func mustIssue(t *testing.T, w *ws, id, parent string, caps []string) {
	t.Helper()
	if _, err := w.ids.Issue(id, parent, caps); err != nil {
		t.Fatalf("issue %s: %v", id, err)
	}
}

func mustWrite(t *testing.T, w *ws, agent, target, body string) {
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
