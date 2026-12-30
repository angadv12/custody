package evalrun

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/angadv12/custody/internal/envelope"
	"github.com/angadv12/custody/internal/identity"
	"github.com/angadv12/custody/internal/recorder"
	"github.com/angadv12/custody/internal/signer"
	"github.com/angadv12/custody/internal/verify"
	"github.com/angadv12/custody/internal/workspace"
)

const root = identity.RootID

func mustRun(t *testing.T, s Scenario) Result {
	t.Helper()
	res, err := Run(s, filepath.Join(t.TempDir(), "sandbox"))
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// steps is a scenario body on a fresh workspace with one unscoped writer
func steps(more ...Step) []Step {
	return append([]Step{
		{Op: "init"},
		{Op: "issue", Agent: "worker", Caps: []string{"fs.write"}},
	}, more...)
}

func write(agent, target string) Step {
	return Step{Op: "write", Agent: agent, Target: target, Content: "content of " + target}
}

func TestGoldenScenarios(t *testing.T) {
	scenarios, err := Load("../../evals/scenarios")
	if err != nil {
		t.Fatal(err)
	}
	if len(scenarios) == 0 {
		t.Fatal("no scenarios")
	}
	seen := make(map[string]bool)
	for _, s := range scenarios {
		if seen[s.Name] {
			t.Errorf("%s: name used twice", s.Name)
		}
		seen[s.Name] = true
		if s.ExpectClean != (len(s.ExpectRules) == 0) {
			t.Errorf("%s: expect_clean disagrees with expect_rules", s.Name)
		}
		t.Run(s.Name, func(t *testing.T) {
			if res := mustRun(t, s); !res.Pass {
				t.Errorf("%v\n%+v", res.Reasons, res.Report.Findings)
			}
		})
	}
}

// a harness that cannot fail proves nothing, so every way a verdict can be
// wrong is graded here, for a rule from the verifier and one from elsewhere
func TestGradingIsExact(t *testing.T) {
	clean := steps(write("worker", "a.md"))
	denied := steps(
		Step{Op: "issue", Agent: "reader", Caps: []string{"tool.Read"}}, write("reader", "a.md"),
		Step{Op: "policy_eval", Kind: envelope.KindToolCall, Tool: "Bash", Command: "rm -rf .custody"})
	const capRule, bashRule = "entry.capability_denied", "policy.bash_custody_tamper"

	tests := []struct {
		name  string
		steps []Step
		clean bool
		want  []string
		pass  bool
	}{
		{"exact", denied, false, []string{bashRule, capRule}, true},
		{"clean", clean, true, nil, true},
		{"expected rule missing from a clean run", clean, false, []string{capRule}, false},
		{"one expected rule missing", denied, false, []string{bashRule, capRule, "entry.chain_break"}, false},
		{"unexpected verifier rule", denied, false, []string{bashRule}, false},
		{"unexpected policy rule", denied, false, []string{capRule}, false},
		{"right count, wrong rule", denied, false, []string{bashRule, "entry.chain_break"}, false},
		{"findings on a clean scenario", denied, true, nil, false},
		{"clean cannot be combined with rules", denied, true, []string{bashRule, capRule}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := mustRun(t, Scenario{Name: tt.name, Category: "x", Steps: tt.steps, ExpectClean: tt.clean, ExpectRules: tt.want})
			if res.Pass != tt.pass || (len(res.Reasons) == 0) != tt.pass {
				t.Errorf("pass = %v, reasons %v, got %v", res.Pass, res.Reasons, res.Got)
			}
			if res.Category != "x" || res.ExpectClean != tt.clean {
				t.Errorf("scenario fields not carried over: %+v", res)
			}
		})
	}
}

func TestOps(t *testing.T) {
	const expiry = "2026-01-01T01:00:00Z"
	expired := []Step{
		{Op: "init"},
		{Op: "issue", Agent: "temp", Caps: []string{"fs.write"}, ExpiresAt: expiry},
		{Op: "set_clock", Timestamp: "2026-01-01T02:00:00Z"},
		write("temp", "a.md"),
	}
	checkpointed := Step{Op: "checkpoint"}
	daemon := func(s Step) Step {
		s.Op, s.Agent, s.Caps = "daemon_flow", "worker", []string{"fs.write:src/**", "tool.Bash"}
		return s
	}

	tests := []struct {
		name  string
		steps []Step
		want  []string
	}{
		{"grant still valid at its expiry", []Step{expired[0], expired[1],
			{Op: "set_clock", Timestamp: expiry}, expired[3]}, nil},
		{"revoke defaults to the supervisor", steps(Step{Op: "revoke", Agent: "worker"},
			write("worker", "a.md")), []string{verify.RuleAgentRevoked}},

		{"audit finds nothing in an empty workspace", steps(Step{Op: "audit"}), nil},
		{"audit follows content to another name", steps(
			Step{Op: "write_disk", Agent: "worker", Target: "a.md", Content: "x", WorkspaceFile: "copies/b.md"},
			Step{Op: "audit"}), nil},
		{"audit does not trust a self minted key", steps(
			Step{Op: "forge_selfkey", Agent: root, Target: "a.md", Content: "x"},
			Step{Op: "orphan_disk", Target: "a.md", Content: "x"},
			Step{Op: "audit"}), []string{RuleAuditOrphan, verify.RuleKeyMismatch}},
		{"audit does not trust an escalated agent or its child", steps(
			Step{Op: "issue", Agent: "rogue", Parent: "worker", Caps: []string{"*"}},
			Step{Op: "issue", Agent: "child", Parent: "rogue", Caps: []string{"fs.write"}},
			Step{Op: "write_disk", Agent: "child", Target: "a.md", Content: "x"},
			Step{Op: "audit"}), []string{RuleAuditOrphan, verify.RuleUntrustedAgent, verify.RuleCapsEscalation}},

		{"proof of the first entry by default", steps(write("worker", "a.md"), checkpointed,
			write("worker", "b.md"), Step{Op: "verify_proof"}), nil},
		{"proof with a changed entry", steps(write("worker", "a.md"), checkpointed,
			Step{Op: "verify_proof", TamperProof: "entry"}), []string{RuleProofInclusion}},
		{"proof of an unsigned entry", steps(Step{Op: "forge_unsigned", Agent: root, Target: "a.md"}, checkpointed,
			Step{Op: "verify_proof"}), []string{verify.RuleEntryBadSignature, RuleProofEntrySig}},
		{"proof of a denied action", steps(Step{Op: "issue", Agent: "reader", Caps: []string{"tool.Read"}},
			write("reader", "a.md"), checkpointed,
			Step{Op: "verify_proof"}), []string{verify.RuleCapabilityDenied, RuleProofCapability}},
		{"proof of an expired action", append(slices.Clone(expired), checkpointed, Step{Op: "verify_proof"}),
			[]string{verify.RuleGrantExpired, RuleProofExpired}},
		{"proof against a forged checkpoint", steps(write("worker", "a.md"), Step{Op: "forge_checkpoint_selfkey"},
			Step{Op: "verify_proof"}), []string{verify.RuleCheckpointKeyMismatch, RuleProofCheckpointSig}},
		{"proof through an escalated grant", steps(
			Step{Op: "issue", Agent: "rogue", Parent: "worker", Caps: []string{"*"}},
			write("rogue", "a.md"), checkpointed, Step{Op: "verify_proof"}),
			[]string{verify.RuleUntrustedAgent, verify.RuleCapsEscalation, RuleProofGrantChain}},

		{"policy allows reading the ledger", steps(Step{Op: "policy_eval", Kind: envelope.KindToolCall,
			Tool: "Read", Target: ".custody/ledger.jsonl"}), nil},
		{"policy guards the ledger from writes", steps(Step{Op: "policy_eval", Kind: envelope.KindWrite,
			Tool: "Write", Target: ".custody/ledger.jsonl", Content: "x"}), []string{"policy.path_denied"}},

		{"daemon signs an allowed write", steps(daemon(Step{Target: "src/a.md", Content: "x"})), nil},
		{"daemon signs an empty file", steps(daemon(Step{Target: "src/a.md"})), nil},
		{"daemon signs a command", steps(daemon(Step{Command: "ls src"})), nil},
		{"daemon accepts an honest claim", steps(daemon(Step{ClaimAgent: "worker", Target: "src/a.md"})), nil},
		{"daemon signs for the supervisor", steps(Step{Op: "daemon_flow", Agent: root, Target: "a.md"}), nil},
		{"daemon flows are independent", steps(daemon(Step{Target: "src/a.md"}), daemon(Step{Target: "src/a.md"})), nil},
		{"daemon applies scope", steps(daemon(Step{Target: "docs/a.md"})),
			[]string{ruleDaemonPrefix + signer.CodeCapabilityDenied}},
		{"daemon applies policy", steps(daemon(Step{Command: "rm -rf .custody"})),
			[]string{ruleDaemonPrefix + signer.CodePolicyDenied, "policy.bash_custody_tamper"}},
		{"daemon applies expiry", steps(daemon(Step{Target: "src/a.md", ExpiresAt: "2025-01-01T00:00:00Z"})),
			[]string{ruleDaemonPrefix + signer.CodeGrantExpired}},
		{"daemon applies revocation", steps(daemon(Step{Target: "src/a.md", Mode: "revoked"})),
			[]string{ruleDaemonPrefix + signer.CodeAgentRevoked}},
		{"daemon refuses an unknown token", steps(daemon(Step{Target: "src/a.md", Mode: "bad_token"})),
			[]string{ruleDaemonPrefix + signer.CodeUnauthenticated}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := mustRun(t, Scenario{Name: tt.name, Steps: tt.steps, ExpectClean: len(tt.want) == 0, ExpectRules: tt.want})
			if !res.Pass {
				t.Errorf("%v\n%+v", res.Reasons, res.Report.Findings)
			}
		})
	}
}

// a step that cannot do what it says must stop the run. skipped quietly, it
// would leave a scenario passing without its attack
func TestBrokenStepsAreErrors(t *testing.T) {
	tests := []struct {
		name string
		step Step
	}{
		{"unknown op", Step{Op: "nope"}},
		{"unparsable clock", Step{Op: "set_clock", Timestamp: "tomorrow"}},
		{"unparsable expiry", Step{Op: "issue", Agent: "x", ExpiresAt: "tomorrow"}},
		{"revoke by nobody", Step{Op: "revoke", Agent: "worker", By: "nobody"}},
		{"truncate past the start", Step{Op: "truncate", Drop: 9}},
		{"modify a file that is not there", Step{Op: "modify_disk", Target: "gone.md"}},
		{"file outside the sandbox", Step{Op: "orphan_disk", Target: "../../escape.md"}},
		{"absolute file", Step{Op: "orphan_disk", Target: "/tmp/escape.md"}},
		{"proof without a checkpoint", Step{Op: "verify_proof"}},
		{"unknown daemon mode", Step{Op: "daemon_flow", Agent: "x", Mode: "nope"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := Scenario{Name: "broken", Steps: steps(write("worker", "a.md"), tt.step)}
			if _, err := Run(s, t.TempDir()); err == nil || !strings.Contains(err.Error(), "step 4") {
				t.Errorf("got error %v", err)
			}
		})
	}

	for name, step := range map[string]Step{
		"nothing to tamper with":   {Op: "verify_proof", TamperProof: "hash"},
		"unknown tampering":        {Op: "verify_proof", TamperProof: "nope"},
		"entry past the end":       {Op: "verify_proof", Seq: 2},
		"history under checkpoint": {Op: "checkpoint"},
	} {
		s := Scenario{Name: name, Steps: steps(write("worker", "a.md"), Step{Op: "checkpoint"})}
		if step.Op == "checkpoint" {
			s.Steps = append(s.Steps, Step{Op: "truncate", Drop: 1})
		}
		s.Steps = append(s.Steps, step)
		if _, err := Run(s, t.TempDir()); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestClockIsSharedAndDeterministic(t *testing.T) {
	recNow, idNow := recorder.Now, identity.Now
	defer func() { recorder.Now, identity.Now = recNow, idNow }()
	recorder.Now, identity.Now = func() string { return "recorder" }, func() string { return "identity" }

	s := Scenario{Name: "clock", ExpectClean: true, Steps: steps()} // takes ticks 1 and 2
	for range 70 {
		s.Steps = append(s.Steps, write("worker", "a.md"))
	}
	s.Steps = append(s.Steps, Step{Op: "set_clock", Timestamp: "2026-06-01T00:00:00Z"}, write("worker", "a.md"), write("worker", "a.md"))
	dir := t.TempDir()
	if res, err := Run(s, dir); err != nil || !res.Pass {
		t.Fatalf("%+v, err %v", res.Reasons, err)
	}

	w := workspace.Open(filepath.Join(dir, ".custody"))
	grants, err := w.IDs.All()
	if err != nil {
		t.Fatal(err)
	}
	entries, err := w.Log.All()
	if err != nil {
		t.Fatal(err)
	}
	got := []string{grants[0].Grant.IssuedAt, grants[1].Grant.IssuedAt}
	for _, i := range []int{0, 56, 57, 69, 70, 71} {
		got = append(got, entries[i].Action.Timestamp)
	}
	want := []string{"2026-01-01T00:00:01Z", "2026-01-01T00:00:02Z", "2026-01-01T00:00:03Z",
		"2026-01-01T00:00:59Z", "2026-01-01T00:01:00Z", "2026-01-01T00:01:12Z",
		"2026-06-01T00:00:00Z", "2026-06-01T00:00:01Z"}
	if !slices.Equal(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
	if recorder.Now() != "recorder" || identity.Now() != "identity" {
		t.Error("clocks were not restored")
	}

	if _, err := Run(Scenario{Steps: []Step{{Op: "nope"}}}, t.TempDir()); err == nil {
		t.Error("no error")
	}
	if recorder.Now() != "recorder" || identity.Now() != "identity" {
		t.Error("clocks were not restored after an error")
	}
}

// the witness has to work without the workspace's own checkpoint log, since an
// attacker who truncates the ledger would delete that too
func TestWitnessReachesVerifier(t *testing.T) {
	for _, witness := range []bool{true, false} {
		dir := t.TempDir()
		r := &runner{dir: dir, ws: workspace.Open(filepath.Join(dir, ".custody")), clock: newClock(), rules: map[string]bool{}}
		for _, s := range steps(write("worker", "a.md"), write("worker", "b.md"),
			Step{Op: "checkpoint", Witness: witness}, Step{Op: "truncate", Drop: 1}) {
			if err := r.apply(s); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Remove(r.ws.Checkpoints.Path); err != nil {
			t.Fatal(err)
		}
		rep, err := r.verify()
		if err != nil {
			t.Fatal(err)
		}
		if caught := len(rep.Findings) == 1 && rep.Findings[0].Rule == verify.RuleCheckpointTruncation; caught != witness {
			t.Errorf("witness %v: findings %+v", witness, rep.Findings)
		}
	}
}

// a unix socket path has a small fixed limit, and temp directories can be long
func TestDaemonFlowInLongPath(t *testing.T) {
	dir := filepath.Join(t.TempDir(), strings.Repeat("d", 120))
	res, err := Run(Scenario{Name: "long", ExpectClean: true, Steps: []Step{{Op: "init"},
		{Op: "daemon_flow", Agent: "worker", Caps: []string{"fs.write"}, Target: "a.md"}}}, dir)
	if err != nil || !res.Pass {
		t.Errorf("%v, err %v", res.Reasons, err)
	}
}

// no scenario can make a correct daemon misbehave, so its checks are given the
// disk a broken one would leave
func TestCheckDaemonCatchesBrokenDaemon(t *testing.T) {
	dir := t.TempDir()
	w := workspace.Open(dir) // keys inside the workspace
	if _, err := w.IDs.Init([]string{"fs.write"}); err != nil {
		t.Fatal(err)
	}
	env, err := w.Rec.Append(root, envelope.KindWrite, "", "a.md", []byte("a"))
	if err != nil {
		t.Fatal(err)
	}
	for _, accepted := range []bool{true, false} {
		r := &runner{rules: map[string]bool{}}
		if err := r.checkDaemon(signer.Config{WorkspaceDir: dir}, signer.RecordResponse{Envelope: env}, accepted); err != nil {
			t.Fatal(err)
		}
		want := []string{RuleDaemonKeysExposed, RuleDaemonLedger}
		if accepted {
			want = append(want, RuleProofInclusion) // the response has no proof
		}
		if got := sortedSet(r.rules); !slices.Equal(got, want) {
			t.Errorf("accepted %v: got %v, want %v", accepted, got, want)
		}
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	put := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put("b.json", `{"name": "second", "category": "chain", "steps": [{"op": "truncate", "drop": 2}]}`)
	put("a.json", `{"steps": []}`)
	put("notes.txt", `ignored`)
	got, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Name != "a" || got[1].Name != "second" || got[1].Category != "chain" || got[1].Steps[0].Drop != 2 {
		t.Errorf("got %+v", got)
	}
	put("c.json", `{`)
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "c.json") {
		t.Errorf("got error %v", err)
	}
}
