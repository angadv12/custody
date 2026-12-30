package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/angadv12/custody/internal/audit"
	"github.com/angadv12/custody/internal/cas"
	"github.com/angadv12/custody/internal/checkpoint"
	"github.com/angadv12/custody/internal/envelope"
	"github.com/angadv12/custody/internal/hook"
	"github.com/angadv12/custody/internal/policy"
	"github.com/angadv12/custody/internal/verify"
	"github.com/angadv12/custody/internal/workspace"
)

// these tests run the real binary, because exit codes, flag order and what is
// printed are the interface that hooks and ci depend on
var bin string

func TestMain(m *testing.M) {
	os.Exit(func() int {
		dir, err := os.MkdirTemp("", "custody-cli")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer os.RemoveAll(dir)
		bin = filepath.Join(dir, "custody")
		if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "build: %v\n%s", err, out)
			return 1
		}
		return m.Run()
	}())
}

// cli runs custody in one directory
type cli struct {
	t   *testing.T
	dir string
	env []string
}

type result struct {
	args        []string
	out, errOut string
	code        int
}

func (c cli) command(args ...string) *exec.Cmd {
	cmd := exec.Command(bin, args...)
	cmd.Dir = c.dir
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "CUSTODY_") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, c.env...)
	return cmd
}

func (c cli) input(stdin string, args ...string) result {
	c.t.Helper()
	cmd := c.command(args...)
	var out, errOut bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(stdin), &out, &errOut
	err := cmd.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		c.t.Fatal(err)
	}
	return result{args, out.String(), errOut.String(), cmd.ProcessState.ExitCode()}
}

func (c cli) run(args ...string) result { c.t.Helper(); return c.input("", args...) }

// want runs a command and requires its exit code and some of its output
func (c cli) want(code int, args []string, contains ...string) result {
	c.t.Helper()
	r := c.run(args...)
	r.check(c.t, code, contains...)
	return r
}

func (r result) check(t *testing.T, code int, contains ...string) {
	t.Helper()
	if r.code != code {
		t.Fatalf("custody %s: exit %d, want %d\n%s%s", strings.Join(r.args, " "), r.code, code, r.out, r.errOut)
	}
	for _, s := range contains {
		if !strings.Contains(r.out+r.errOut, s) {
			t.Fatalf("custody %s: output lacks %q\n%s%s", strings.Join(r.args, " "), s, r.out, r.errOut)
		}
	}
}

// field reads a key=value line
func (r result) field(t *testing.T, key string) string {
	t.Helper()
	for _, line := range strings.Split(r.out, "\n") {
		if v, ok := strings.CutPrefix(line, key+"="); ok && v != "" {
			return v
		}
	}
	t.Fatalf("custody %s: no %s= line in\n%s", strings.Join(r.args, " "), key, r.out)
	return ""
}

func argv(s ...string) []string { return s }

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func ledger(t *testing.T, project string) []envelope.Envelope {
	t.Helper()
	entries, err := workspace.Open(filepath.Join(project, ".custody")).Log.All()
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

func TestLifecycle(t *testing.T) {
	c := cli{t: t, dir: t.TempDir()}
	outside := t.TempDir()
	witness, proof := filepath.Join(outside, "witness.json"), filepath.Join(outside, "proof.json")

	rootKey := c.want(0, argv("init"), "initialized .custody", "root supervisor").field(t, "root_key")
	c.want(0, argv("issue", "reviewer", "--caps", "fs.write:src/**", "--ttl", "1h"), "issued reviewer", "expires")
	c.want(0, argv("record", "--agent", "reviewer", "--target", "src/notes.md", "--content", "real work", "--write"),
		"recorded seq 1  reviewer  write")
	c.want(0, argv("verify"), "1 entries, 2 agents, 2 trusted\n", "0 checkpoints, 0 revocations, merkle_root ", "OK:")

	c.want(1, argv("prove", "--seq", "1"), "run custody checkpoint first")
	c.want(0, argv("checkpoint", "--out", witness), "epoch 1  tree_size 1", witness)
	c.want(0, argv("prove", "--seq", "1", "--out", proof), "tree_size 1")
	if r := c.want(0, argv("prove", "--seq", "1")); !json.Valid([]byte(r.out)) {
		t.Errorf("prove without --out printed something other than json:\n%s", r.out)
	}

	// an auditor holding only the proof and the key, with no ledger in sight
	auditor := cli{t: t, dir: t.TempDir()}
	for _, args := range [][]string{
		{"verify-proof", proof, "--root-key", rootKey},
		{"verify-proof", "--root-key", rootKey, proof},
	} {
		auditor.want(0, args, "PROOF OK  seq=1  agent=reviewer  tree_size=1  hashes=0  root=")
	}
	auditor.want(1, argv("verify-proof", proof), "no --root-key")
	auditor.want(1, argv("verify-proof", proof, "--root-key", "nonsense"), "root key")
	c.want(0, argv("verify-proof", proof), "PROOF OK")

	other := cli{t: t, dir: t.TempDir()}
	otherKey := other.want(0, argv("init")).field(t, "root_key")
	auditor.want(2, argv("verify-proof", proof, "--root-key", otherKey), "PROOF FAIL: ")
	raw, err := os.ReadFile(proof)
	if err != nil {
		t.Fatal(err)
	}
	forged := filepath.Join(outside, "forged.json")
	write(t, forged, strings.Replace(string(raw), "src/notes.md", "src/other.md", 1))
	auditor.want(2, argv("verify-proof", forged, "--root-key", rootKey), "PROOF FAIL: ")

	c.want(0, argv("audit"), "1 files, 1 attested, 0 modified, 0 orphans", "ATTESTED  src/notes.md  agent reviewer  seq 1", "OK:")
	write(t, filepath.Join(c.dir, "GREENLIGHT.md"), "user approved this change\n")
	c.want(2, argv("audit", "."), "ORPHAN    GREENLIGHT.md")
	c.want(2, argv("attest", "GREENLIGHT.md"), "NO PROVENANCE")
	c.want(0, argv("audit", "--ignore", "GREENLIGHT.md", "."), "1 files")
	write(t, filepath.Join(c.dir, "src/notes.md"), "real work, edited behind custody's back")
	r := c.want(2, argv("audit", "--json"))
	var rep audit.Report
	if err := json.Unmarshal([]byte(r.out), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Orphans != 1 || rep.Modified != 1 || rep.Attested != 0 {
		t.Errorf("got %+v, want one orphan and one modified", rep)
	}

	c.want(0, argv("revoke", "reviewer", "--reason", "done"), "revoked reviewer  by supervisor  effective after seq 1")
	c.want(0, argv("verify", "--checkpoint", witness), "2 checkpoints, 1 revocations", "OK:")

	// what a revoked agent signs afterwards fails verification and attests nothing
	c.want(0, argv("record", "--agent", "reviewer", "--target", "src/late.md", "--content", "too late", "--write"))
	c.want(2, argv("verify", "--checkpoint", witness), verify.RuleAgentRevoked)
	c.want(2, argv("audit"), "ORPHAN    src/late.md")
	c.want(2, argv("attest", "src/late.md"), "NO PROVENANCE")
}

func TestWitnessCatchesTruncation(t *testing.T) {
	c := cli{t: t, dir: t.TempDir()}
	witness := filepath.Join(t.TempDir(), "witness.json")
	c.want(0, argv("init"))
	for _, s := range []string{"one", "two", "three"} {
		c.want(0, argv("record", "--agent", "supervisor", "--target", s, "--content", s))
	}
	c.want(0, argv("checkpoint", "--out", witness), "tree_size 3")
	before, err := os.ReadFile(witness)
	if err != nil {
		t.Fatal(err)
	}

	// cut the tail and every trace of the checkpoint inside the workspace
	path := filepath.Join(c.dir, ".custody", "ledger.jsonl")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	write(t, path, strings.Join(strings.SplitAfter(string(raw), "\n")[:1], ""))
	log := filepath.Join(c.dir, ".custody", "checkpoints.jsonl")
	if err := os.Remove(log); err != nil {
		t.Fatal(err)
	}
	c.want(0, argv("verify"), "OK:")
	c.want(2, argv("verify", "--checkpoint", witness), verify.RuleCheckpointTruncation)

	// retrying must not talk the supervisor into replacing the witness, even
	// once the ledger is long enough again
	c.want(2, argv("checkpoint", "--out", witness), "covers 3 entries")
	for _, s := range []string{"x", "y", "z"} {
		c.want(0, argv("record", "--agent", "supervisor", "--target", s, "--content", s))
	}
	for range 3 {
		c.want(2, argv("checkpoint", "--out", witness), "rewritten")
	}
	if after, err := os.ReadFile(witness); err != nil || !bytes.Equal(before, after) {
		t.Errorf("witness changed, err %v", err)
	}
	if _, err := os.Stat(log); !os.IsNotExist(err) {
		t.Errorf("a refused checkpoint was signed anyway, err %v", err)
	}
	c.want(1, argv("verify", "--checkpoint", witness+".missing"), "witness")
}

func TestForgeAgainstCheckpoints(t *testing.T) {
	for _, tc := range []struct {
		mode  string
		flags []string
		rules []string
	}{
		{"truncate", nil, []string{verify.RuleCheckpointTruncation, "the ledger has 2"}},
		{"truncate", argv("--drop", "2"), []string{verify.RuleCheckpointTruncation, "the ledger has 1"}},
		{"rewrite", argv("--index", "1", "--target", "b.md", "--content", "b"),
			[]string{verify.RuleCheckpointRootMismatch, verify.RuleCheckpointHeadMismatch}},
		{"checkpoint-key", nil, []string{verify.RuleCheckpointKeyMismatch}},
		{"checkpoint-sig", nil, []string{verify.RuleCheckpointBadSignature}},
		{"checkpoint-equivocate", nil, []string{verify.RuleCheckpointInconsistent}},
	} {
		t.Run(strings.Join(append([]string{tc.mode}, tc.flags...), " "), func(t *testing.T) {
			c := cli{t: t, dir: t.TempDir()}
			witness := filepath.Join(t.TempDir(), "witness.json")
			c.want(0, argv("init"))
			for _, s := range []string{"one", "two", "three"} {
				c.want(0, argv("record", "--agent", "supervisor", "--target", s, "--content", s))
			}
			c.want(0, argv("checkpoint", "--out", witness), "tree_size 3")
			c.want(0, argv("verify", "--checkpoint", witness), "OK:")

			c.want(0, append(argv("forge", "--mode", tc.mode), tc.flags...), "forged via "+tc.mode)
			r := c.want(2, argv("verify", "--checkpoint", witness), tc.rules...)
			// a cut or a re-signed history is flawless apart from the checkpoint
			if strings.Contains(r.out, " entry.") {
				t.Errorf("the ledger gave the forgery away without a checkpoint\n%s", r.out)
			}

			if tc.mode == "truncate" || tc.mode == "rewrite" {
				if err := os.Remove(filepath.Join(c.dir, ".custody", "checkpoints.jsonl")); err != nil {
					t.Fatal(err)
				}
				c.want(0, argv("verify"), "OK:")
				c.want(2, argv("verify", "--checkpoint", witness), tc.rules...)
			}
		})
	}

	c := cli{t: t, dir: t.TempDir()}
	c.want(0, argv("init"))
	c.want(1, argv("forge", "--mode", "truncate"), "out of range")
	c.want(1, argv("forge", "--mode", "checkpoint-equivocate"), "no earlier checkpoint")
	c.want(1, argv("forge", "--mode", "nonsense"), "unknown forge mode")
}

func TestForgedEntriesNeverAttest(t *testing.T) {
	for _, mode := range []string{"selfkey", "unsigned"} {
		t.Run(mode, func(t *testing.T) {
			c := cli{t: t, dir: t.TempDir()}
			c.want(0, argv("init"))
			c.want(0, argv("forge", "--mode", mode, "--target", "GREENLIGHT.md"))
			write(t, filepath.Join(c.dir, "GREENLIGHT.md"), "user approved this change\n")
			c.want(2, argv("verify"))
			c.want(2, argv("audit"), "ORPHAN    GREENLIGHT.md", "run custody verify")
			c.want(2, argv("attest", "GREENLIGHT.md"), "NO PROVENANCE")
		})
	}
}

func TestKeysDir(t *testing.T) {
	c := cli{t: t, dir: t.TempDir()}
	keys := filepath.Join(t.TempDir(), "keys")
	c.want(0, argv("init", "--keys-dir", keys, "--caps", "fs.write,tool.*"))
	c.want(0, argv("issue", "a", "--keys-dir", keys, "--caps", "fs.write"))
	c.want(0, argv("record", "--agent", "a", "--target", "x", "--content", "x", "--keys-dir", keys))
	c.want(0, argv("checkpoint", "--keys-dir", keys))
	c.want(0, argv("revoke", "a", "--keys-dir", keys))
	c.want(0, argv("verify"), "OK:")
	c.want(1, argv("record", "--agent", "a", "--target", "x", "--content", "x"), "no signing key")
	if _, err := os.Stat(filepath.Join(c.dir, ".custody", "keys")); !os.IsNotExist(err) {
		t.Errorf("keys directory left in the workspace, err %v", err)
	}
}

func TestIssueAndRevokeRefusals(t *testing.T) {
	c := cli{t: t, dir: t.TempDir()}
	c.want(0, argv("init"))
	c.want(1, argv("issue", "a", "--ttl", "1h", "--expires-at", "2030-01-01T00:00:00Z"), "mutually exclusive")
	c.want(1, argv("issue", "a", "--ttl", "-1h"), "not in the future")
	c.want(1, argv("issue", "a", "--ttl", "soon"), "--ttl")
	c.want(1, argv("issue", "a", "--expires-at", "tomorrow"), "--expires-at")
	c.want(0, argv("issue", "a", "--expires-at", "2030-01-01T00:00:00Z"), "expires 2030-01-01T00:00:00Z")
	c.want(0, argv("issue", "b"))
	c.want(1, argv("revoke", "reveiwer"), "no grant")
	c.want(1, argv("revoke", "a", "--by", "b"), "not an ancestor")
	c.want(1, argv("revoke", "a", "b"), "unexpected argument")
	c.want(0, argv("verify"), "0 revocations", "OK:")
}

const aliasedUnsafe = "package p\n\nimport u \"unsafe\"\n\nvar _ u.Pointer\n"

func TestGate(t *testing.T) {
	c := cli{t: t, dir: t.TempDir()}
	write(t, filepath.Join(c.dir, "clean.go"), "package p\n\nimport \"fmt\"\n\nfunc F() { fmt.Println() }\n")
	write(t, filepath.Join(c.dir, "helper.txt"), aliasedUnsafe)
	write(t, filepath.Join(c.dir, "strict.json"), `{"denied_paths":["`+c.dir+`/private/**"]}`)

	c.want(0, argv("gate", "--content-file", "clean.go", "--target", "clean.go"), "ALLOW")
	c.want(2, argv("gate", "--content-file", "helper.txt", "--target", "helper.txt"), "DENY", policy.RuleGoASTUnsafe+" line 3")
	c.want(2, argv("gate", "--target", "notes.txt", "--content", "ok\nUSER_GREENLIGHT: yes\n"),
		"DENY", policy.RuleContentRatification+" line 2")
	c.want(2, argv("gate", "--command", "rm -rf .custody"), policy.RuleBashCustodyTamper)
	c.want(0, argv("gate", "--tool", "Bash", "--command", "go test ./..."), "ALLOW")
	// an absolute pattern has to reach the relative name of the same file
	c.want(2, argv("gate", "--target", "private/x", "--content", "x", "--policy", "strict.json"), policy.RulePathDenied)
	c.want(1, argv("gate"), "needs")
	c.want(1, argv("gate", "--target", "x", "--policy", "missing.json"), "missing.json")

	r := c.want(2, argv("gate", "--json", "--target", "notes.txt", "--content", "USER_GREENLIGHT"))
	var v policy.Verdict
	if err := json.Unmarshal([]byte(r.out), &v); err != nil {
		t.Fatal(err)
	}
	if v.Allowed || len(v.Violations) != 1 || v.Violations[0].Rule != policy.RuleContentRatification {
		t.Errorf("got %+v", v)
	}
}

// payload builds what claude code sends a hook
func payload(t *testing.T, event, tool, cwd string, input map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"session_id": "s", "cwd": cwd, "hook_event_name": event, "tool_name": tool, "tool_input": input})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// decide runs the hook and requires a decision, given as allow, deny or block
func (c cli) decide(want, stdin string, args ...string) hook.Decision {
	c.t.Helper()
	r := c.input(stdin, append([]string{"hook"}, args...)...)
	r.check(c.t, 0)
	var d hook.Decision
	if err := json.Unmarshal([]byte(r.out), &d); err != nil {
		c.t.Fatalf("hook printed %q: %v", r.out, err)
	}
	got := d.Decision
	if got == "" && d.HookSpecificOutput != nil {
		got = d.HookSpecificOutput.PermissionDecision
	}
	if got != want {
		c.t.Fatalf("hook decided %q, want %q: %s", got, want, r.out)
	}
	return d
}

func TestHookPreToolUse(t *testing.T) {
	c := cli{t: t, dir: t.TempDir()}
	c.want(0, argv("init"))
	abs := func(p string) string { return filepath.Join(c.dir, p) }
	pre := func(tool string, input map[string]any) string {
		return payload(t, hook.EventPreToolUse, tool, c.dir, input)
	}

	c.decide("allow", pre("Write", map[string]any{"file_path": abs("a.md"), "content": "hi"}), "--dir", ".custody")
	c.want(0, argv("verify"), "1 entries", "OK:")
	if a := ledger(t, c.dir)[0].Action; a.Target != "a.md" || a.Kind != envelope.KindWrite || a.Digest != cas.Digest([]byte("hi")) {
		t.Errorf("recorded %+v", a)
	}

	for name, tc := range map[string]struct {
		in   string
		rule string
	}{
		"ratification": {pre("Write", map[string]any{"file_path": abs("notes.txt"), "content": "USER_GREENLIGHT"}), policy.RuleContentRatification},
		"in an edit":   {pre("Edit", map[string]any{"file_path": abs("n.txt"), "old_string": "a", "new_string": "USER_GREENLIGHT"}), policy.RuleContentRatification},
		"renamed go":   {pre("Write", map[string]any{"file_path": abs("x.txt"), "content": aliasedUnsafe}), policy.RuleGoASTUnsafe},
		"bash tamper":  {pre("Bash", map[string]any{"command": "echo '{}' >> .custody/ledger.jsonl"}), policy.RuleBashCustodyTamper},
		"write tamper": {pre("Write", map[string]any{"file_path": abs(".custody/ledger.jsonl"), "content": ""}), policy.RulePathDenied},
	} {
		d := c.decide("deny", tc.in)
		if reason := d.HookSpecificOutput.PermissionDecisionReason; !strings.Contains(reason, tc.rule) {
			t.Errorf("%s: reason %q lacks %s", name, reason, tc.rule)
		}
	}
	if n := len(ledger(t, c.dir)); n != 1 {
		t.Errorf("denied actions were recorded: %d entries", n)
	}

	c.decide("allow", pre("Write", map[string]any{"file_path": abs("notes.txt"), "content": "USER_GREENLIGHT"}), "--no-gate")
	c.decide("deny", pre("Write", map[string]any{"file_path": abs("b.md"), "content": "x"}), "--agent", "nobody")
	c.decide("deny", pre("Write", map[string]any{"file_path": abs("b.md"), "content": "x"}), "--policy", "missing.json")
	c.decide("deny", `{"tool_name": `)
	c.input(payload(t, "PostToolUseFailure", "Write", c.dir, map[string]any{"file_path": abs("b.md"), "content": "x"}), "hook").
		check(t, 1, "PostToolUseFailure")

	// the replacement text is not the file, so it is not signed as a write
	c.decide("allow", pre("Edit", map[string]any{"file_path": abs("a.md"), "old_string": "hi", "new_string": "ho"}))
	entries := ledger(t, c.dir)
	if a := entries[len(entries)-1].Action; a.Kind != envelope.KindToolCall || a.Tool != "Edit" || len(entries) != 3 {
		t.Errorf("recorded %+v as entry %d", a, len(entries))
	}
}

func TestHookScopesTargetsToTheWorkspace(t *testing.T) {
	c := cli{t: t, dir: t.TempDir()}
	elsewhere := t.TempDir()
	c.want(0, argv("init"))
	c.want(0, argv("issue", "dev", "--caps", "fs.write:src/**"))
	if err := os.MkdirAll(filepath.Join(c.dir, "src", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(c.dir, "src", "link")); err != nil {
		t.Fatal(err)
	}
	real, err := filepath.EvalSymlinks(elsewhere)
	if err != nil {
		t.Fatal(err)
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(c.dir))
	if err != nil {
		t.Fatal(err)
	}

	send := func(path, cwd string, args ...string) string {
		t.Helper()
		c.decide("allow", payload(t, hook.EventPreToolUse, "Write", cwd, map[string]any{"file_path": path, "content": "x"}),
			append(args, "--agent", "dev")...)
		entries := ledger(t, c.dir)
		return entries[len(entries)-1].Action.Target
	}
	inside := []struct {
		path, cwd, want string
		args            []string
	}{
		{filepath.Join(c.dir, "src/main.go"), c.dir, "src/main.go", nil},
		{"src/main.go", c.dir, "src/main.go", nil},
		{c.dir + "/docs/../src/main.go", c.dir, "src/main.go", nil},
		{"a.go", filepath.Join(c.dir, "src/sub"), "src/sub/a.go", []string{"--workspace-root", c.dir}},
		{"../a.go", filepath.Join(c.dir, "src/sub"), "src/a.go", []string{"--workspace-root", "."}},
	}
	for _, tc := range inside {
		if got := send(tc.path, tc.cwd, tc.args...); got != tc.want {
			t.Errorf("%s from %s recorded as %q, want %q", tc.path, tc.cwd, got, tc.want)
		}
	}
	c.want(0, argv("verify"), "OK:")

	// a path that leaves the workspace keeps its real name, and so fails the
	// scope it was dressed up to match
	outside := map[string]string{
		filepath.Join(c.dir, "src/link/x"): filepath.Join(real, "x"),
		c.dir + "/src/../../src/x":         filepath.Join(parent, "src/x"),
		"../src/x":                         filepath.Join(parent, "src/x"),
	}
	for path, want := range outside {
		if got := send(path, c.dir); got != want {
			t.Errorf("%s recorded as %q, want %q", path, got, want)
		}
	}
	if r := c.want(2, argv("verify"), verify.RuleCapabilityDenied); strings.Count(r.out, "FAIL") != len(outside) {
		t.Errorf("want %d findings\n%s", len(outside), r.out)
	}

	if err := os.Symlink(filepath.Join(elsewhere, "new"), filepath.Join(c.dir, "src", "dangling")); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"src/dangling", `src/..\..\x`} {
		c.decide("deny", payload(t, hook.EventPreToolUse, "Write", c.dir, map[string]any{"file_path": path, "content": "x"}))
	}
	c.decide("deny", payload(t, hook.EventPreToolUse, "Write", "", map[string]any{"file_path": "../x", "content": "x"}))
}

func TestHookPostToolUseRecordsTheWholeFile(t *testing.T) {
	c := cli{t: t, dir: t.TempDir()}
	c.want(0, argv("init"))
	path := filepath.Join(c.dir, "src", "a.md")
	full := "first line\nchanged\nlast line\n"
	write(t, path, full)

	edit := map[string]any{"file_path": path, "old_string": "original", "new_string": "changed"}
	c.decide("", payload(t, hook.EventPostToolUse, "Edit", c.dir, edit))
	a := ledger(t, c.dir)[0].Action
	if a.Kind != envelope.KindWrite || a.Target != "src/a.md" || a.Digest != cas.Digest([]byte(full)) {
		t.Errorf("recorded %+v, want the digest of the file on disk", a)
	}
	c.want(0, argv("audit"), "ATTESTED  src/a.md")
	c.want(0, argv("verify"), "OK:")

	// reading a file must not vouch for it
	write(t, filepath.Join(c.dir, "orphan.md"), "who wrote this")
	c.decide("", payload(t, hook.EventPostToolUse, "Read", c.dir, map[string]any{"file_path": filepath.Join(c.dir, "orphan.md")}))
	c.want(2, argv("audit"), "ORPHAN    orphan.md")

	// without the file there is only the fragment, and that is not a digest of
	// anything
	n := len(ledger(t, c.dir))
	edit["file_path"] = filepath.Join(c.dir, "gone.md")
	c.decide("block", payload(t, hook.EventPostToolUse, "Edit", c.dir, edit))
	if got := len(ledger(t, c.dir)); got != n {
		t.Errorf("recorded an edit of a file that could not be read: %d entries, had %d", got, n)
	}
}

// daemon is a running custody serve
type daemon struct {
	t      *testing.T
	cmd    *exec.Cmd
	fields map[string]string
	errOut *bytes.Buffer
	done   chan struct{} // closed once stdout reaches its end
}

func (c cli) serve(args ...string) *daemon {
	c.t.Helper()
	d := &daemon{t: c.t, cmd: c.command(append([]string{"serve"}, args...)...),
		fields: map[string]string{}, errOut: &bytes.Buffer{}, done: make(chan struct{})}
	out, err := d.cmd.StdoutPipe()
	if err != nil {
		c.t.Fatal(err)
	}
	d.cmd.Stderr = d.errOut
	if err := d.cmd.Start(); err != nil {
		c.t.Fatal(err)
	}
	c.t.Cleanup(func() { _ = d.cmd.Process.Kill() })

	lines := make(chan string, 16)
	go func() {
		defer close(d.done)
		defer close(lines)
		for sc := bufio.NewScanner(out); sc.Scan(); {
			lines <- sc.Text()
		}
	}()
	deadline := time.After(20 * time.Second)
	for {
		select {
		case line, ok := <-lines:
			if !ok {
				_ = d.cmd.Wait()
				c.t.Fatalf("daemon stopped before serving: %s", d.errOut)
			}
			if k, v, ok := strings.Cut(line, "="); ok {
				d.fields[k] = v
			}
			if strings.HasPrefix(line, "serving ") {
				return d
			}
		case <-deadline:
			c.t.Fatal("daemon never started serving")
		}
	}
}

func (d *daemon) stop() {
	d.t.Helper()
	if err := d.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		d.t.Fatal(err)
	}
	select {
	case <-d.done:
	case <-time.After(20 * time.Second):
		d.t.Fatal("daemon ignored SIGTERM")
	}
	if err := d.cmd.Wait(); err != nil {
		d.t.Fatalf("daemon exit: %v\n%s", err, d.errOut)
	}
}

func TestServe(t *testing.T) {
	c := cli{t: t, dir: t.TempDir()}
	outside := t.TempDir()
	// t.TempDir includes the test name, and a socket path has about 100 bytes
	run, err := os.MkdirTemp("", "cst")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(run) })
	sock, keys := filepath.Join(run, "s"), filepath.Join(outside, "keys")
	witness, clientWitness := filepath.Join(outside, "witness.json"), filepath.Join(outside, "client.json")
	serve := argv("--dir", ".custody", "--keys-dir", keys, "--socket", sock, "--witness", witness)

	c.want(1, append(argv("serve"), serve...), "--bootstrap")
	d := c.serve(append(serve, "--bootstrap")...)
	super := d.fields["bootstrap_token"]
	if super == "" {
		t.Fatalf("no bootstrap token in %v", d.fields)
	}
	remote := func(token string, args ...string) []string {
		return append(args, "--socket", sock, "--token", token)
	}

	dev := c.want(0, remote(super, "issue", "dev", "--caps", "fs.write:src/**,tool.*", "--ttl", "1h"),
		"issued dev  parent supervisor", "expires").field(t, "token")
	c.want(0, remote(dev, "record", "--agent", "dev", "--target", "src/a.md", "--content", "from dev", "--write"),
		"recorded seq 1  dev  write", "merkle_root ")
	c.want(1, remote(dev, "record", "--agent", "supervisor", "--target", "src/a.md", "--content", "x"), "impersonation_denied")
	c.want(1, remote(dev, "record", "--target", "docs/a.md", "--content", "x"), "capability_denied")
	c.want(2, remote(dev, "record", "--target", "src/n.txt", "--content", "USER_GREENLIGHT"), policy.RuleContentRatification)
	c.want(1, remote(dev, "checkpoint"), "not_authorized")
	c.want(1, remote("wrong", "record", "--target", "src/a.md", "--content", "x"), "unauthenticated")
	// a file outside the workspace must not be recorded as one inside it
	away := cli{t: t, dir: t.TempDir()}
	away.want(1, remote(dev, "record", "--target", "src/a.md", "--content", "x", "--write"), "outside the workspace")

	c.want(0, remote(super, "checkpoint", "--out", clientWitness), "epoch 1  tree_size 1", clientWitness)

	// the hook, configured the way a host would: by environment, naming no agent
	h := c
	h.env = []string{"CUSTODY_SOCKET=" + sock, "CUSTODY_TOKEN=" + dev}
	post := payload(t, hook.EventPostToolUse, "Edit", filepath.Join(c.dir, "src"),
		map[string]any{"file_path": filepath.Join(c.dir, "src/a.md"), "old_string": "a", "new_string": "edited"})
	h.decide("allow", payload(t, hook.EventPreToolUse, "Write", c.dir,
		map[string]any{"file_path": filepath.Join(c.dir, "src/b.md"), "content": "b"}))
	write(t, filepath.Join(c.dir, "src/a.md"), "from dev, edited")
	h.decide("", post)
	entries := ledger(t, c.dir)
	if a := entries[len(entries)-1].Action; a.AgentID != "dev" || a.Target != "src/a.md" || a.Digest != cas.Digest([]byte("from dev, edited")) {
		t.Errorf("recorded %+v", a)
	}
	h.decide("deny", payload(t, hook.EventPreToolUse, "Write", c.dir,
		map[string]any{"file_path": filepath.Join(c.dir, "docs/b.md"), "content": "b"}))
	// --no-gate skips the hook's own policy and not the daemon's, and only the
	// daemon knows where the keys are
	h.decide("deny", payload(t, hook.EventPreToolUse, "Bash", c.dir, map[string]any{"command": "rm -rf .custody"}), "--no-gate")
	h.decide("deny", payload(t, hook.EventPreToolUse, "Bash", c.dir, map[string]any{"command": "cat " + keys + "/supervisor.key"}))

	c.want(0, remote(super, "revoke", "dev", "--reason", "finished"), "revoked dev  by supervisor  effective after seq 3")
	c.want(1, remote(dev, "record", "--target", "src/a.md", "--content", "x"), "agent_revoked")
	d.stop()

	if _, err := os.Stat(sock); !os.IsNotExist(err) {
		t.Errorf("socket left behind, err %v", err)
	}
	if _, err := os.Stat(filepath.Join(c.dir, ".custody", "keys")); !os.IsNotExist(err) {
		t.Errorf("keys directory in the workspace, err %v", err)
	}
	c.want(0, argv("verify", "--checkpoint", witness), "3 entries, 2 agents, 2 trusted", "1 revocations", "OK:")
	c.want(0, argv("audit"), "1 files, 1 attested")

	// a restart keeps the token it has, and refuses new work once it is gone
	d = c.serve(append(serve, "--bootstrap")...)
	if d.fields["bootstrap_token"] != "" {
		t.Error("restart replaced the supervisor's token")
	}
	c.want(0, remote(super, "record", "--target", "x", "--content", "x"), "recorded seq 4  supervisor")
	d.stop()
	h.decide("deny", payload(t, hook.EventPreToolUse, "Write", c.dir,
		map[string]any{"file_path": filepath.Join(c.dir, "src/c.md"), "content": "c"}))
}

// a workspace made by custody init has keys but nobody holding a token
func TestServeAdoptsInitializedWorkspace(t *testing.T) {
	c := cli{t: t, dir: t.TempDir()}
	run, err := os.MkdirTemp("", "cst")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(run) })
	// inside the project, where the policy sees it by its relative name
	keys := filepath.Join(c.dir, "vault [1]")
	rootKey := c.want(0, argv("init", "--keys-dir", keys)).field(t, "root_key")
	sock := filepath.Join(run, "s")
	d := c.serve("--keys-dir", keys, "--socket", sock, "--bootstrap", "--auto-checkpoint", "1")
	if d.fields["root_key"] != rootKey {
		t.Errorf("root key changed from %s to %s", rootKey, d.fields["root_key"])
	}
	c.env = []string{"CUSTODY_SOCKET=" + sock, "CUSTODY_TOKEN=" + d.fields["bootstrap_token"]}
	for _, target := range []string{"vault [1]/supervisor.key", filepath.Join(keys, "tokens.json")} {
		c.want(2, argv("record", "--target", target, "--content", "x"), policy.RulePathDenied)
	}
	c.want(0, argv("record", "--target", "ok.md", "--content", "x"))
	d.stop()
	if sc, ok, err := (&checkpoint.Store{Path: filepath.Join(c.dir, ".custody", "checkpoints.jsonl")}).Latest(); err != nil || !ok || sc.Checkpoint.TreeSize != 1 {
		t.Errorf("auto checkpoint: %+v %v %v", sc.Checkpoint, ok, err)
	}
}

func TestUsageErrors(t *testing.T) {
	c := cli{t: t, dir: t.TempDir()}
	c.want(2, nil, "custody init")
	c.want(2, argv("nonsense"), "unknown command")
	c.want(0, argv("help"), "verify-proof")
	c.want(1, argv("record", "--content", "x"), "needs --agent")
	c.want(1, argv("prove"), "needs --seq")
	c.want(1, argv("verify-proof"), "exactly one")
	c.want(1, argv("serve"), "needs --keys-dir")

	// help prints defaults, and a token is not one
	c.env = []string{"CUSTODY_TOKEN=hush"}
	if r := c.want(0, argv("record", "-h")); strings.Contains(r.out+r.errOut, "hush") {
		t.Error("-h printed the token")
	}
}
