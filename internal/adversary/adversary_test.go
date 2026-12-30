package adversary_test

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/angadv12/custody/internal/adversary"
	"github.com/angadv12/custody/internal/envelope"
	"github.com/angadv12/custody/internal/identity"
	"github.com/angadv12/custody/internal/verify"
	"github.com/angadv12/custody/internal/workspace"
)

const root = identity.RootID

// fixture is a workspace with writes by two agents and, unless a test wants
// none, a checkpoint over them with a witness outside the workspace
type fixture struct {
	*workspace.Workspace
	t       *testing.T
	witness string
}

func newFixture(t *testing.T, writes int) *fixture {
	t.Helper()
	dir := t.TempDir()
	f := &fixture{Workspace: workspace.Open(filepath.Join(dir, ".custody")), t: t}
	_, err := f.IDs.Init([]string{"fs.write", "tool.*"})
	f.must(err)
	_, err = f.IDs.Issue("worker", root, []string{"fs.write"})
	f.must(err)
	for i := range writes {
		agent := []string{root, "worker"}[i%2]
		_, err := f.Rec.Append(agent, envelope.KindWrite, "", "notes.md", []byte{'a' + byte(i)})
		f.must(err)
	}
	return f
}

func (f *fixture) must(err error) {
	f.t.Helper()
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) checkpoint() {
	f.t.Helper()
	entries, err := f.Log.All()
	f.must(err)
	priv, err := f.IDs.LoadPrivate(root)
	f.must(err)
	sc, err := f.Checkpoints.Mint(entries, priv, identity.Now())
	f.must(err)
	f.witness = filepath.Join(filepath.Dir(f.Dir), "witness.json")
	f.must(f.Checkpoints.WriteWitness(f.witness, sc))
}

// wantRules asserts the exact set of rules the verifier reports
func (f *fixture) wantRules(want ...string) {
	f.t.Helper()
	rep, err := verify.RunWithOptions(f.IDs, f.Log, f.CAS,
		verify.Options{Checkpoints: f.Checkpoints, WitnessPath: f.witness})
	f.must(err)
	var got []string
	for _, x := range rep.Findings {
		got = append(got, x.Rule)
	}
	slices.Sort(got)
	got = slices.Compact(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		f.t.Errorf("got rules %v, want %v\n%+v", got, want, rep.Findings)
	}
}

func (f *fixture) ledger() []byte {
	f.t.Helper()
	raw, err := os.ReadFile(f.Log.Path)
	f.must(err)
	return raw
}

func TestEntryForgeries(t *testing.T) {
	tests := []struct {
		name   string
		attack func(w *workspace.Workspace) error
		want   []string
	}{
		{"self key", func(w *workspace.Workspace) error {
			return adversary.SelfKey(w, root, "GREENLIGHT.md", "ok")
		}, []string{verify.RuleKeyMismatch}},
		{"unsigned", func(w *workspace.Workspace) error {
			return adversary.Unsigned(w, "worker", "GREENLIGHT.md", "ok")
		}, []string{verify.RuleEntryBadSignature}},
		{"tamper", func(w *workspace.Workspace) error {
			return adversary.Tamper(w, 0, "GREENLIGHT.md")
		}, []string{verify.RuleEntryBadSignature, verify.RuleChainBreak}},
		{"swap artifact", func(w *workspace.Workspace) error {
			return adversary.SwapArtifact(w, 1, "swapped")
		}, []string{verify.RuleContentMismatch}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, 2)
			f.wantRules()
			f.must(tt.attack(f.Workspace))
			f.wantRules(tt.want...)
		})
	}
}

func TestOrphanFileLeavesLedgerAlone(t *testing.T) {
	f := newFixture(t, 1)
	before := f.ledger()
	p := filepath.Join(t.TempDir(), "GREENLIGHT.md")
	f.must(adversary.OrphanFile(p, "ok"))
	if got, err := os.ReadFile(p); err != nil || string(got) != "ok" {
		t.Errorf("orphan holds %q, err %v", got, err)
	}
	if !bytes.Equal(before, f.ledger()) {
		t.Error("ledger changed")
	}
	f.wantRules()
}

func TestTruncate(t *testing.T) {
	f := newFixture(t, 3)
	before := f.ledger()
	f.must(adversary.Truncate(f.Workspace, 1))
	after := f.ledger()
	if !bytes.HasPrefix(before, after) || bytes.Count(after, []byte("\n")) != 2 {
		t.Error("ledger is not the first two original lines")
	}
	// the point of the attack: nothing left behind is wrong
	f.wantRules()

	f = newFixture(t, 3)
	f.checkpoint()
	f.must(adversary.Truncate(f.Workspace, 1))
	f.wantRules(verify.RuleCheckpointTruncation)

	f = newFixture(t, 2)
	f.checkpoint()
	f.must(adversary.Truncate(f.Workspace, 2))
	f.wantRules(verify.RuleCheckpointTruncation)
}

func TestRewriteHistory(t *testing.T) {
	for _, index := range []int{0, 1, 2} {
		f := newFixture(t, 3)
		original, err := f.Log.All()
		f.must(err)
		f.must(adversary.RewriteHistory(f.Workspace, index, "GREENLIGHT.md", "forged"))

		entries, err := f.Log.All()
		f.must(err)
		if len(entries) != 3 || entries[index].Action.Target != "GREENLIGHT.md" {
			t.Fatalf("index %d: rewrite did not take: %+v", index, entries)
		}
		if body, err := f.CAS.Get(entries[index].Action.Digest); err != nil || string(body) != "forged" {
			t.Errorf("index %d: stored content is %q, err %v", index, body, err)
		}
		for i := range entries {
			if changed := entries[i] != original[i]; changed != (i >= index) {
				t.Errorf("index %d: entry %d changed = %v", index, i, changed)
			}
		}
		// without a checkpoint the forged history verifies clean
		f.wantRules()

		f = newFixture(t, 3)
		f.checkpoint()
		f.must(adversary.RewriteHistory(f.Workspace, index, "GREENLIGHT.md", "forged"))
		f.wantRules(verify.RuleCheckpointRootMismatch, verify.RuleCheckpointHeadMismatch)
	}
}

func TestRewriteHistoryToolCall(t *testing.T) {
	f := newFixture(t, 0)
	_, err := f.Rec.Append(root, envelope.KindToolCall, "Bash", "ls", nil)
	f.must(err)
	f.must(adversary.RewriteHistory(f.Workspace, 0, "pwd", ""))
	entries, err := f.Log.All()
	f.must(err)
	if a := entries[0].Action; a.Target != "pwd" || a.Digest != "" {
		t.Errorf("got %+v", a)
	}
	f.wantRules()
}

func TestCheckpointForgeries(t *testing.T) {
	tests := []struct {
		name   string
		attack func(*workspace.Workspace) error
		want   []string
	}{
		{"self key", adversary.ForgeCheckpointSelfKey, []string{verify.RuleCheckpointKeyMismatch}},
		{"unsigned", adversary.ForgeCheckpointUnsigned, []string{verify.RuleCheckpointBadSignature}},
		{"equivocate", adversary.ForgeCheckpointEquivocate, []string{verify.RuleCheckpointInconsistent,
			verify.RuleCheckpointRootMismatch, verify.RuleCheckpointHeadMismatch}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, 2)
			f.checkpoint()
			f.wantRules()
			before := f.ledger()
			f.must(tt.attack(f.Workspace))
			f.wantRules(tt.want...)
			if !bytes.Equal(before, f.ledger()) {
				t.Error("ledger changed")
			}
			if all, err := f.Checkpoints.All(); err != nil || len(all) != 2 {
				t.Errorf("%d checkpoints, err %v", len(all), err)
			}
		})
	}
}

// the forged checkpoint has to be caught on its own, not only next to a real one
func TestCheckpointForgeriesWithoutHistory(t *testing.T) {
	f := newFixture(t, 1)
	f.must(adversary.ForgeCheckpointSelfKey(f.Workspace))
	f.wantRules(verify.RuleCheckpointKeyMismatch)

	f = newFixture(t, 0)
	f.must(adversary.ForgeCheckpointUnsigned(f.Workspace))
	f.wantRules(verify.RuleCheckpointBadSignature)
}

func TestEquivocateAfterLedgerGrew(t *testing.T) {
	f := newFixture(t, 1)
	f.checkpoint()
	_, err := f.Rec.Append("worker", envelope.KindWrite, "", "more.md", []byte("more"))
	f.must(err)
	f.must(adversary.ForgeCheckpointEquivocate(f.Workspace))
	f.wantRules(verify.RuleCheckpointInconsistent,
		verify.RuleCheckpointRootMismatch, verify.RuleCheckpointHeadMismatch)
}

func TestImpossibleAttacksAreErrors(t *testing.T) {
	f := newFixture(t, 2)
	before := f.ledger()
	w := f.Workspace
	for name, err := range map[string]error{
		"truncate nothing":           adversary.Truncate(w, 0),
		"truncate negative":          adversary.Truncate(w, -1),
		"truncate too many":          adversary.Truncate(w, 3),
		"rewrite negative":           adversary.RewriteHistory(w, -1, "x", "x"),
		"rewrite past the end":       adversary.RewriteHistory(w, 2, "x", "x"),
		"tamper past the end":        adversary.Tamper(w, 2, "x"),
		"swap past the end":          adversary.SwapArtifact(w, 2, "x"),
		"equivocate with no earlier": adversary.ForgeCheckpointEquivocate(w),
	} {
		if err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if !bytes.Equal(before, f.ledger()) {
		t.Error("a failed attack changed the ledger")
	}

	f.checkpoint()
	f.must(adversary.Truncate(w, 1))
	if adversary.ForgeCheckpointEquivocate(w) == nil {
		t.Error("equivocated over a ledger shorter than its checkpoint")
	}
}
