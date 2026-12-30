// package evalrun is the golden set harness
//
// each scenario is a sequence of steps plus the exact set of rules every layer
// together is expected to report: the verifier, the policy engine, the file
// audit, proof bundles and the signing daemon. grading is set equality, not
// "contains", so a scenario fails both when a layer misses an attack and when
// it over-reports on a clean workspace. false positives are how a security tool
// gets turned off, so they have to fail the build too
package evalrun

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/angadv12/custody/internal/adversary"
	"github.com/angadv12/custody/internal/audit"
	"github.com/angadv12/custody/internal/checkpoint"
	"github.com/angadv12/custody/internal/envelope"
	"github.com/angadv12/custody/internal/identity"
	"github.com/angadv12/custody/internal/merkle"
	"github.com/angadv12/custody/internal/policy"
	"github.com/angadv12/custody/internal/recorder"
	"github.com/angadv12/custody/internal/signer"
	"github.com/angadv12/custody/internal/verify"
	"github.com/angadv12/custody/internal/workspace"
)

// rules reported by layers that return errors or counts rather than named
// findings. a daemon refusal reports as ruleDaemonPrefix plus its error code
const (
	RuleAuditOrphan   = "audit.orphan"
	RuleAuditModified = "audit.modified"

	RuleProofInclusion     = "proof.inclusion_failed"
	RuleProofEntrySig      = "proof.entry_bad_signature"
	RuleProofCapability    = "proof.capability_denied"
	RuleProofExpired       = "proof.grant_expired"
	RuleProofCheckpointSig = "proof.checkpoint_bad_signature"
	RuleProofGrantChain    = "proof.grant_chain_invalid"

	// RuleDaemonKeysExposed means a private key directory appeared where the
	// agents can read it, and RuleDaemonLedger that the ledger on disk is not
	// what the daemon's answer implies. a correct daemon never causes either
	RuleDaemonKeysExposed = "daemon.keys_exposed"
	RuleDaemonLedger      = "daemon.ledger_mismatch"

	ruleDaemonPrefix = "daemon."
)

// Step is one action in a scenario. Op says which fields it reads
type Step struct {
	Op      string   `json:"op"`
	Agent   string   `json:"agent,omitempty"`
	Parent  string   `json:"parent,omitempty"`
	Caps    []string `json:"caps,omitempty"`
	Tool    string   `json:"tool,omitempty"`
	Target  string   `json:"target,omitempty"`
	Content string   `json:"content,omitempty"`
	Index   int      `json:"index,omitempty"`

	// ExpiresAt ends the grant made by issue and daemon_flow
	ExpiresAt string `json:"expires_at,omitempty"`
	// Timestamp is what set_clock sets
	Timestamp string `json:"timestamp,omitempty"`

	// By is who revokes, the supervisor unless set
	By     string `json:"by,omitempty"`
	Reason string `json:"reason,omitempty"`

	// Drop is how many entries truncate removes
	Drop int `json:"drop,omitempty"`
	// Witness makes checkpoint also save a copy outside the workspace. every
	// verification after it is given that copy
	Witness bool `json:"witness,omitempty"`

	// Kind and Command describe the action for policy_eval and daemon_flow
	Kind    string `json:"kind,omitempty"`
	Command string `json:"command,omitempty"`

	// WorkspaceFile is the path the disk ops use under the work directory when
	// it is not the same as Target
	WorkspaceFile string `json:"workspace_file,omitempty"`

	// Seq is the entry verify_proof proves, the first unless set. TamperProof
	// corrupts the bundle on its way to the verifier: "hash" or "entry"
	Seq         uint64 `json:"seq,omitempty"`
	TamperProof string `json:"tamper_proof,omitempty"`

	// ClaimAgent is who a daemon_flow request says it is from, which should be
	// whoever the token belongs to. Mode changes the state of that token first:
	// "revoked" revokes its agent, "bad_token" presents one never issued
	ClaimAgent string `json:"claim_agent,omitempty"`
	Mode       string `json:"mode,omitempty"`
}

// Scenario is one golden case
type Scenario struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Category    string   `json:"category,omitempty"`
	Steps       []Step   `json:"steps"`
	ExpectClean bool     `json:"expect_clean"`
	ExpectRules []string `json:"expect_rules"`
}

// Result is the graded outcome of one scenario. Got covers every layer, while
// Report is the offline verifier's alone
type Result struct {
	Name        string        `json:"name"`
	Category    string        `json:"category,omitempty"`
	Pass        bool          `json:"pass"`
	ExpectClean bool          `json:"expect_clean"`
	Reasons     []string      `json:"reasons,omitempty"`
	Got         []string      `json:"rules_reported"`
	Want        []string      `json:"rules_expected"`
	Report      verify.Report `json:"report"`
}

// Load reads every scenario file in a directory, sorted by filename so runs
// are reproducible
func Load(dir string) ([]Scenario, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)

	out := make([]Scenario, 0, len(paths))
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		var s Scenario
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Base(p), err)
		}
		if s.Name == "" {
			s.Name = strings.TrimSuffix(filepath.Base(p), ".json")
		}
		out = append(out, s)
	}
	return out, nil
}

// runMu serializes Run, which replaces the process wide clocks
var runMu sync.Mutex

// Run executes one scenario in dir and grades everything the layers reported
//
// dir is the sandbox. the custody workspace is dir/.custody, the files the disk
// ops touch are in dir/work, and the witness sits beside them, so nothing an
// attack does to the workspace reaches it
func Run(s Scenario, dir string) (Result, error) {
	runMu.Lock()
	defer runMu.Unlock()

	// a fixed clock keeps every signed timestamp identical across runs, so a
	// scenario that starts failing did so because behavior changed, not because
	// of when it ran
	clk := newClock()
	recNow, idNow := recorder.Now, identity.Now
	recorder.Now, identity.Now = clk.now, clk.now
	defer func() { recorder.Now, identity.Now = recNow, idNow }()

	r := &runner{
		dir:   dir,
		ws:    workspace.Open(filepath.Join(dir, ".custody")),
		clock: clk,
		rules: make(map[string]bool),
	}
	for i, step := range s.Steps {
		if err := r.apply(step); err != nil {
			return Result{}, fmt.Errorf("%s step %d (%s): %w", s.Name, i+1, step.Op, err)
		}
	}

	rep, err := r.verify()
	if err != nil {
		return Result{}, err
	}
	for _, f := range rep.Findings {
		r.report(f.Rule)
	}

	got := sortedSet(r.rules)
	var want []string
	if !s.ExpectClean {
		want = slices.Clone(s.ExpectRules)
		sort.Strings(want)
	}

	res := Result{Name: s.Name, Category: s.Category, ExpectClean: s.ExpectClean, Got: got, Want: want, Report: rep}
	if !slices.Equal(got, want) {
		res.Reasons = append(res.Reasons,
			"expected rules ["+strings.Join(want, " ")+"], got ["+strings.Join(got, " ")+"]")
	}
	res.Pass = len(res.Reasons) == 0
	return res, nil
}

// clock advances one second per reading. the lock is for the daemon, which
// reads it from its own goroutines
type clock struct {
	mu   sync.Mutex
	base time.Time
	tick int
}

func newClock() *clock {
	return &clock{base: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
}

func (c *clock) now() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tick++
	return c.base.Add(time.Duration(c.tick) * time.Second).Format(time.RFC3339)
}

// set makes the next reading ts, with the ones after it counting on from there
func (c *clock) set(ts string) error {
	t, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.base, c.tick = t.UTC().Add(-time.Second), 0
	return nil
}

// runner is one scenario in progress
type runner struct {
	dir     string
	ws      *workspace.Workspace
	clock   *clock
	witness string // empty until a checkpoint step asks for one
	daemons int
	rules   map[string]bool // everything any layer has reported
}

func (r *runner) report(rule string) { r.rules[rule] = true }

func (r *runner) workDir() string { return filepath.Join(r.dir, "work") }

func (r *runner) verify() (verify.Report, error) {
	return verify.RunWithOptions(r.ws.IDs, r.ws.Log, r.ws.CAS,
		verify.Options{Checkpoints: r.ws.Checkpoints, WitnessPath: r.witness})
}

func (r *runner) apply(s Step) error {
	w := r.ws
	switch s.Op {
	case "init":
		_, err := w.IDs.Init(defaultCaps(s.Caps))
		return err
	case "issue":
		_, err := w.IDs.IssueWithOptions(s.Agent, orDefault(s.Parent, identity.RootID), s.Caps,
			identity.IssueOptions{ExpiresAt: s.ExpiresAt})
		return err
	case "set_clock":
		return r.clock.set(s.Timestamp)
	case "revoke":
		_, head, err := w.Log.Head()
		if err != nil {
			return err
		}
		_, err = w.IDs.Revoke(s.Agent, orDefault(s.By, identity.RootID), head, s.Reason)
		return err
	case "checkpoint":
		return r.checkpoint(s.Witness)

	case "write":
		_, err := w.Rec.Append(s.Agent, envelope.KindWrite, "", s.Target, []byte(s.Content))
		return err
	case "tool_call":
		_, err := w.Rec.Append(s.Agent, envelope.KindToolCall, s.Tool, s.Target, nil)
		return err
	case "write_disk":
		if _, err := w.Rec.Append(s.Agent, envelope.KindWrite, "", s.Target, []byte(s.Content)); err != nil {
			return err
		}
		return r.writeWork(s)
	case "modify_disk":
		p, err := r.workPath(s)
		if err != nil {
			return err
		}
		// a misspelled path would otherwise create an orphan instead
		if _, err := os.Stat(p); err != nil {
			return err
		}
		return r.writeWork(s)
	case "orphan_disk":
		return r.writeWork(s)

	case "forge_selfkey":
		return adversary.SelfKey(w, s.Agent, s.Target, s.Content)
	case "forge_unsigned":
		return adversary.Unsigned(w, s.Agent, s.Target, s.Content)
	case "tamper":
		return adversary.Tamper(w, s.Index, s.Target)
	case "swap_artifact":
		return adversary.SwapArtifact(w, s.Index, s.Content)
	case "orphan_file":
		return adversary.OrphanFile(filepath.Join(r.dir, s.Target), s.Content)
	case "truncate":
		return adversary.Truncate(w, s.Drop)
	case "rewrite_history":
		return adversary.RewriteHistory(w, s.Index, s.Target, s.Content)
	case "forge_checkpoint_selfkey":
		return adversary.ForgeCheckpointSelfKey(w)
	case "forge_checkpoint_unsigned":
		return adversary.ForgeCheckpointUnsigned(w)
	case "forge_checkpoint_equivocate":
		return adversary.ForgeCheckpointEquivocate(w)

	case "policy_eval":
		return r.policyEval(s)
	case "audit":
		return r.audit()
	case "verify_proof":
		return r.verifyProof(s)
	case "daemon_flow":
		return r.daemonFlow(s)
	default:
		return fmt.Errorf("unknown op %q", s.Op)
	}
}

func (r *runner) checkpoint(witness bool) error {
	entries, err := r.ws.Log.All()
	if err != nil {
		return err
	}
	priv, err := r.ws.IDs.LoadPrivate(identity.RootID)
	if err != nil {
		return err
	}
	sc, err := r.ws.Checkpoints.Mint(entries, priv, identity.Now())
	if err != nil || !witness {
		return err
	}
	r.witness = filepath.Join(r.dir, "witness.json")
	return r.ws.Checkpoints.WriteWitness(r.witness, sc)
}

// workPath is where a disk op puts its file. a scenario directory can come from
// anywhere, so a path that would leave the sandbox is refused
func (r *runner) workPath(s Step) (string, error) {
	name := orDefault(s.WorkspaceFile, s.Target)
	if !filepath.IsLocal(name) {
		return "", fmt.Errorf("path %q is outside the work directory", name)
	}
	return filepath.Join(r.workDir(), name), nil
}

func (r *runner) writeWork(s Step) error {
	p, err := r.workPath(s)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return os.WriteFile(p, []byte(s.Content), 0o644)
}

func (r *runner) policyEval(s Step) error {
	engine, err := policy.New(policy.DefaultConfig())
	if err != nil {
		return err
	}
	in := policy.ActionInput{AgentID: s.Agent, Kind: s.Kind, Tool: s.Tool, Target: s.Target, Command: s.Command}
	// content that is present but empty means a write of an empty file, which
	// is not what a step without content describes
	if s.Content != "" {
		in.Content = []byte(s.Content)
	}
	for _, v := range engine.Evaluate(in).Violations {
		r.report(v.Rule)
	}
	return nil
}

func (r *runner) audit() error {
	rep, err := r.verify()
	if err != nil {
		return err
	}
	grants, err := r.ws.IDs.All()
	if err != nil {
		return err
	}
	keys, trusted, err := trustedAgents(grants, rep)
	if err != nil {
		return err
	}
	entries, err := r.ws.Log.All()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(r.workDir(), 0o755); err != nil {
		return err
	}
	files, err := audit.Run(r.workDir(), audit.BindKeys(entries, keys), trusted, nil)
	if err != nil {
		return err
	}
	if files.Orphans > 0 {
		r.report(RuleAuditOrphan)
	}
	if files.Modified > 0 {
		r.report(RuleAuditModified)
	}
	return nil
}

// trustedAgents recovers from a report which agents the verifier trusts, along
// with the registered key of each agent. an agent is trusted when no grant
// between it and the root has a finding
func trustedAgents(grants []identity.SignedGrant, rep verify.Report) (map[string]string, map[string]bool, error) {
	bad := make(map[string]bool)
	for _, f := range rep.Findings {
		// a duplicate does not invalidate the first grant, which is the one used
		if strings.HasPrefix(f.Rule, "grant.") && f.Rule != verify.RuleDuplicateAgent {
			bad[f.Agent] = true
		}
	}
	keys, parent := make(map[string]string), make(map[string]string)
	for _, sg := range grants {
		if g := sg.Grant; keys[g.AgentID] == "" {
			keys[g.AgentID], parent[g.AgentID] = g.PublicKey, g.ParentID
		}
	}

	trusted := make(map[string]bool)
	for id := range keys {
		// a cycle has a finding on every member, so this walk always ends
		cur := id
		for keys[cur] != "" && !bad[cur] && cur != identity.RootID {
			cur = parent[cur]
		}
		if cur == identity.RootID && keys[cur] != "" && !bad[cur] {
			trusted[id] = true
		}
	}
	// the verifier only publishes how many it trusts. a different count means
	// this reading of its findings has drifted from what it does
	if len(trusted) != rep.Trusted {
		return nil, nil, fmt.Errorf("derived %d trusted agents, the verifier trusts %d", len(trusted), rep.Trusted)
	}
	return keys, trusted, nil
}

// verifyProof plays both ends of a proof: it builds a bundle from the
// workspace, then checks it with nothing but the root's public key
func (r *runner) verifyProof(s Step) error {
	entries, err := r.ws.Log.All()
	if err != nil {
		return err
	}
	grants, err := r.ws.IDs.All()
	if err != nil {
		return err
	}
	root, err := r.ws.IDs.Find(identity.RootID)
	if err != nil {
		return err
	}
	sc, ok, err := r.ws.Checkpoints.Latest()
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("no checkpoint to prove against")
	}
	seq := s.Seq
	if seq == 0 {
		seq = 1
	}
	bundle, err := checkpoint.BuildProofBundle(entries, seq, sc, grants)
	if err != nil {
		return err
	}
	if err := tamperBundle(&bundle, s.TamperProof); err != nil {
		return err
	}

	// a bundle is a file someone sends, so what gets checked has been through
	// its serialized form
	raw, err := json.Marshal(bundle)
	if err != nil {
		return err
	}
	var received checkpoint.ProofBundle
	if err := json.Unmarshal(raw, &received); err != nil {
		return err
	}
	if err := checkpoint.VerifyProofBundle(received, root.Grant.PublicKey); err != nil {
		rule, ok := proofRule(err)
		if !ok {
			return err
		}
		r.report(rule)
	}
	return nil
}

func tamperBundle(b *checkpoint.ProofBundle, how string) error {
	switch how {
	case "":
		return nil
	case "hash":
		if len(b.Inclusion.Hashes) == 0 {
			return errors.New("a proof over one entry has no sibling hash to tamper with")
		}
		h, err := hex.DecodeString(b.Inclusion.Hashes[0])
		if err != nil {
			return err
		}
		h[0] ^= 1
		b.Inclusion.Hashes[0] = hex.EncodeToString(h)
		return nil
	case "entry":
		b.Entry.Action.Target += ".tampered"
		return nil
	default:
		return fmt.Errorf("unknown tamper_proof %q", how)
	}
}

// proofRule names a verification failure. an error that is not a verdict on the
// bundle, such as an unusable root key, has no rule
func proofRule(err error) (string, bool) {
	for _, m := range []struct {
		err  error
		rule string
	}{
		{checkpoint.ErrCheckpointSignature, RuleProofCheckpointSig},
		{checkpoint.ErrInclusion, RuleProofInclusion},
		{checkpoint.ErrGrantChain, RuleProofGrantChain},
		{checkpoint.ErrEntrySignature, RuleProofEntrySig},
		{checkpoint.ErrGrantExpired, RuleProofExpired},
		{checkpoint.ErrCapabilityDenied, RuleProofCapability},
	} {
		if errors.Is(err, m.err) {
			return m.rule, true
		}
	}
	return "", false
}

const (
	daemonTimeout = 30 * time.Second

	// maxSocketPath is below the smallest limit a supported system puts on a
	// unix socket path, 104 bytes on macos
	maxSocketPath = 100
)

// daemonFlow starts a real signing daemon on a workspace of its own, has an
// agent ask it to record one action over the socket, and reports the refusal or
// checks what was signed
func (r *runner) daemonFlow(s Step) (err error) {
	r.daemons++
	dir := filepath.Join(r.dir, "daemon")
	if r.daemons > 1 {
		dir = fmt.Sprintf("%s-%d", dir, r.daemons)
	}
	project := filepath.Join(dir, "project")
	cfg := signer.Config{
		WorkspaceDir:  filepath.Join(project, ".custody"),
		KeysDir:       filepath.Join(dir, "keys"),
		WorkspaceRoot: project,
		SocketPath:    filepath.Join(dir, "s.sock"),
	}
	if err := os.MkdirAll(project, 0o755); err != nil {
		return err
	}
	if len(cfg.SocketPath) > maxSocketPath {
		short, err := os.MkdirTemp("", "cs")
		if err != nil {
			return err
		}
		defer os.RemoveAll(short)
		cfg.SocketPath = filepath.Join(short, "s.sock")
	}

	srv, err := signer.NewServer(cfg)
	if err != nil {
		return err
	}
	if err := srv.Start(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), daemonTimeout)
	defer cancel()
	// the daemon reads the eval clock, so it must be gone before Run restores it
	defer func() { err = errors.Join(err, srv.Shutdown(ctx)) }()

	client, err := daemonAgent(ctx, srv, cfg.SocketPath, s)
	if err != nil {
		return err
	}
	resp, err := client.Record(ctx, daemonRequest(s))
	var refused *signer.APIError
	if err != nil && !errors.As(err, &refused) {
		return err
	}
	if refused != nil {
		r.report(ruleDaemonPrefix + refused.Code)
		for _, v := range refused.Violations {
			r.report(v.Rule)
		}
	}
	return r.checkDaemon(cfg, resp, refused == nil)
}

// daemonAgent bootstraps the workspace, issues the step's agent and returns a
// client holding the token that agent would present
func daemonAgent(ctx context.Context, srv *signer.Server, socket string, s Step) (*signer.Client, error) {
	token, _, err := srv.Bootstrap([]string{"*"})
	if err != nil {
		return nil, err
	}
	root := signer.NewClient(socket, token)
	if s.Agent != identity.RootID {
		issued, err := root.Issue(ctx, signer.IssueRequest{AgentID: s.Agent, Caps: s.Caps, ExpiresAt: s.ExpiresAt})
		if err != nil {
			return nil, err
		}
		token = issued.Token
	}
	switch s.Mode {
	case "":
	case "revoked":
		if _, err := root.Revoke(ctx, signer.RevokeRequest{AgentID: s.Agent, Reason: s.Reason}); err != nil {
			return nil, err
		}
	case "bad_token":
		token = strings.Repeat("0", len(token))
	default:
		return nil, fmt.Errorf("unknown daemon mode %q", s.Mode)
	}
	return signer.NewClient(socket, token), nil
}

// daemonRequest describes the step's action. a step with a command is a Bash
// call and any other is a write, unless Kind or Tool says otherwise
func daemonRequest(s Step) signer.RecordRequest {
	req := signer.RecordRequest{AgentID: s.ClaimAgent, Kind: s.Kind, Tool: s.Tool, Target: s.Target, Command: s.Command}
	if req.Kind == "" {
		req.Kind = envelope.KindWrite
		if s.Command != "" {
			req.Kind = envelope.KindToolCall
		}
	}
	if req.Tool == "" && s.Command != "" {
		req.Tool = "Bash"
	}
	if req.Kind == envelope.KindWrite || s.Content != "" {
		req.Content = []byte(s.Content)
	}
	return req
}

// checkDaemon looks at what the daemon left on disk, which is what counts
// whatever it answered: no keys in reach of the agents, nothing recorded for a
// refusal, and for a success an entry that its own proof and the offline
// verifier both accept
func (r *runner) checkDaemon(cfg signer.Config, resp signer.RecordResponse, accepted bool) error {
	if _, err := os.Lstat(filepath.Join(cfg.WorkspaceDir, "keys")); err == nil {
		r.report(RuleDaemonKeysExposed)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	w := workspace.Open(cfg.WorkspaceDir)
	entries, err := w.Log.All()
	if err != nil {
		return err
	}
	rep, err := verify.Run(w.IDs, w.Log, w.CAS)
	if err != nil {
		return err
	}
	for _, f := range rep.Findings {
		r.report(f.Rule)
	}

	if !accepted {
		if len(entries) != 0 {
			r.report(RuleDaemonLedger)
		}
		return nil
	}
	if len(entries) != 1 || entries[0] != resp.Envelope || rep.MerkleRoot != resp.MerkleRoot {
		r.report(RuleDaemonLedger)
	}
	if !merkle.VerifyInclusionProof(merkle.EnvelopeLeaf(resp.Envelope), resp.InclusionProof, resp.MerkleRoot) {
		r.report(RuleProofInclusion)
	}
	return nil
}

func defaultCaps(caps []string) []string {
	if len(caps) == 0 {
		return []string{"fs.write", "tool.*"}
	}
	return caps
}

func orDefault(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

func sortedSet(set map[string]bool) []string {
	var out []string
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
