package signer

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/angadv12/custody/internal/cas"
	"github.com/angadv12/custody/internal/checkpoint"
	"github.com/angadv12/custody/internal/envelope"
	"github.com/angadv12/custody/internal/identity"
	"github.com/angadv12/custody/internal/merkle"
	"github.com/angadv12/custody/internal/policy"
	"github.com/angadv12/custody/internal/recorder"
	"github.com/angadv12/custody/internal/verify"
)

type fixture struct {
	t         testing.TB
	cfg       Config
	srv       *Server
	root      *Client
	rootToken string
}

// newFixture starts a bootstrapped daemon on a real socket. it avoids TempDir
// because a socket path has to fit in about a hundred bytes
func newFixture(t testing.TB, tweak func(*Config)) *fixture {
	t.Helper()
	dir, err := os.MkdirTemp("", "cs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	project := filepath.Join(dir, "project")
	if err := os.Mkdir(project, 0o755); err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, cfg: Config{
		WorkspaceDir:  filepath.Join(project, ".custody"),
		KeysDir:       filepath.Join(dir, "keys"),
		WorkspaceRoot: project,
		SocketPath:    filepath.Join(dir, "s.sock"),
		WitnessPath:   filepath.Join(dir, "witness.json"),
	}}
	if tweak != nil {
		tweak(&f.cfg)
	}
	f.start()
	t.Cleanup(f.stop)
	f.rootToken, _, err = f.srv.Bootstrap([]string{"*"})
	if err != nil {
		t.Fatal(err)
	}
	f.root = f.client(f.rootToken)
	return f
}

func (f *fixture) start() {
	f.t.Helper()
	srv, err := NewServer(f.cfg)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		f.t.Fatal(err)
	}
	f.srv = srv
}

func (f *fixture) stop() {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := f.srv.Shutdown(ctx); err != nil {
		f.t.Error(err)
	}
}

func (f *fixture) client(token string) *Client {
	c := NewClient(f.cfg.SocketPath, token)
	f.t.Cleanup(c.http.CloseIdleConnections)
	return c
}

func (f *fixture) issue(parent *Client, id string, caps ...string) *Client {
	f.t.Helper()
	resp, err := parent.Issue(context.Background(), IssueRequest{AgentID: id, Caps: caps})
	if err != nil {
		f.t.Fatalf("issue %s: %v", id, err)
	}
	return f.client(resp.Token)
}

func (f *fixture) ws(name string) string { return filepath.Join(f.cfg.WorkspaceDir, name) }

func (f *fixture) entries() []envelope.Envelope {
	f.t.Helper()
	all, err := f.srv.ws.Log.All()
	if err != nil {
		f.t.Fatal(err)
	}
	return all
}

func write(target, content string) RecordRequest {
	return RecordRequest{Kind: envelope.KindWrite, Tool: "Write", Target: target, Content: []byte(content)}
}

func bash(command string) RecordRequest {
	return RecordRequest{Kind: envelope.KindToolCall, Tool: "Bash", Command: command}
}

func mustRecord(t testing.TB, c *Client, req RecordRequest) RecordResponse {
	t.Helper()
	resp, err := c.Record(context.Background(), req)
	if err != nil {
		t.Fatalf("record %+v: %v", req, err)
	}
	return resp
}

func wantErr(t testing.TB, err error, status int, code string, rules ...string) {
	t.Helper()
	var e *APIError
	if !errors.As(err, &e) {
		t.Fatalf("got %v, want %d %s", err, status, code)
	}
	if e.StatusCode != status || e.Code != code {
		t.Fatalf("got %d %s (%s), want %d %s", e.StatusCode, e.Code, e.Message, status, code)
	}
	for _, rule := range rules {
		if !slices.ContainsFunc(e.Violations, func(v policy.Violation) bool { return v.Rule == rule }) {
			t.Fatalf("violations %+v do not include %s", e.Violations, rule)
		}
	}
}

func wantDenied(t testing.TB, c *Client, req RecordRequest, code string, rules ...string) {
	t.Helper()
	_, err := c.Record(context.Background(), req)
	wantErr(t, err, http.StatusForbidden, code, rules...)
}

func proves(r RecordResponse) bool {
	return r.InclusionProof.TreeSize == int(r.TreeSize) &&
		merkle.VerifyInclusionProof(merkle.EnvelopeLeaf(r.Envelope), r.InclusionProof, r.MerkleRoot)
}

func mode(t testing.TB, p string) os.FileMode {
	t.Helper()
	info, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

func TestKeysStayOutOfWorkspace(t *testing.T) {
	f := newFixture(t, nil)
	child := f.issue(f.root, "coder", "fs.write")
	mustRecord(t, child, write("a.txt", "hello"))
	if _, err := f.root.Checkpoint(context.Background()); err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(f.ws("keys")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("workspace has a keys directory: %v", err)
	}
	var secrets []string
	for _, id := range []string{identity.RootID, "coder"} {
		p := filepath.Join(f.cfg.KeysDir, id+".key")
		if m := mode(t, p); m != 0o600 {
			t.Errorf("%s has mode %o", p, m)
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		secrets = append(secrets, strings.TrimSpace(string(raw)))
	}
	secrets = append(secrets, f.rootToken, child.token)
	if m := mode(t, filepath.Join(f.cfg.KeysDir, tokensFile)); m != 0o600 {
		t.Errorf("token file has mode %o", m)
	}
	if m := mode(t, f.cfg.SocketPath); m != 0o600 {
		t.Errorf("socket has mode %o", m)
	}

	err := filepath.WalkDir(f.cfg.WorkspaceDir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(p)
		for _, s := range secrets {
			if strings.Contains(string(raw), s) {
				t.Errorf("%s holds a private key or token", p)
			}
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestLifecycle(t *testing.T) {
	f := newFixture(t, nil)
	ctx := context.Background()

	h, err := f.client("").Health(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if want := (HealthResponse{Status: "ok", MerkleRoot: merkle.RootHex(nil), Agents: 1}); h != want {
		t.Fatalf("health of an empty workspace: %+v", h)
	}

	child := f.issue(f.root, "coder", "fs.write", "tool.Bash")
	for i := range 5 {
		r := mustRecord(t, child, write(fmt.Sprintf("src/%d.txt", i), fmt.Sprint("file ", i)))
		if r.Envelope.Action.AgentID != "coder" || r.TreeSize != uint64(i+1) || !proves(r) {
			t.Fatalf("entry %d: %+v", i, r)
		}
	}
	last := mustRecord(t, child, bash("go test ./..."))
	// an empty file still has a digest
	if r := mustRecord(t, child, write("empty", "")); r.Envelope.Action.Digest != cas.Digest(nil) {
		t.Fatalf("empty file signed with digest %q", r.Envelope.Action.Digest)
	}

	sc, err := f.root.Checkpoint(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !sc.VerifySignature(f.srv.rootPub) || sc.Checkpoint.TreeSize != 7 {
		t.Fatalf("checkpoint %+v", sc)
	}
	witness, err := (&checkpoint.Store{}).ReadWitness(f.cfg.WitnessPath)
	if err != nil || witness != sc {
		t.Fatalf("witness %+v, %v", witness, err)
	}
	proof, err := merkle.BuildInclusionProof(merkle.EnvelopeLeaves(f.entries()), 5)
	if err != nil || !merkle.VerifyInclusionProof(merkle.EnvelopeLeaf(last.Envelope), proof, sc.Checkpoint.RootHash) {
		t.Fatalf("entry is not in the checkpointed tree: %v", err)
	}

	rep, err := verify.Run(f.srv.ws.IDs, f.srv.ws.Log, f.srv.ws.CAS)
	if err != nil || !rep.OK() {
		t.Fatalf("offline verify: %+v, %v", rep, err)
	}
	if h, err = f.root.Health(ctx); err != nil || h.TreeSize != 7 || h.Agents != 2 || h.Checkpoints != 1 ||
		h.MerkleRoot != sc.Checkpoint.RootHash {
		t.Fatalf("health %+v, %v", h, err)
	}
}

func TestAuthentication(t *testing.T) {
	f := newFixture(t, nil)
	ctx := context.Background()
	for name, token := range map[string]string{"missing": "", "invalid": strings.Repeat("ab", 32)} {
		t.Run(name, func(t *testing.T) {
			c := f.client(token)
			_, err := c.Record(ctx, write("a", "a"))
			wantErr(t, err, http.StatusUnauthorized, CodeUnauthenticated)
			_, err = c.Issue(ctx, IssueRequest{AgentID: "x"})
			wantErr(t, err, http.StatusUnauthorized, CodeUnauthenticated)
			_, err = c.Revoke(ctx, RevokeRequest{AgentID: "x"})
			wantErr(t, err, http.StatusUnauthorized, CodeUnauthenticated)
			_, err = c.Checkpoint(ctx)
			wantErr(t, err, http.StatusUnauthorized, CodeUnauthenticated)
		})
	}

	child := f.issue(f.root, "coder", "fs.write")
	req := write("a", "a")
	req.AgentID = identity.RootID
	wantDenied(t, child, req, CodeImpersonation)
	req.AgentID = "coder"
	mustRecord(t, child, req)

	// a replaced token stops working at once
	fresh, err := f.srv.MintToken("coder")
	if err != nil {
		t.Fatal(err)
	}
	_, err = child.Record(ctx, req)
	wantErr(t, err, http.StatusUnauthorized, CodeUnauthenticated)
	mustRecord(t, f.client(fresh), req)
	if _, err := f.srv.MintToken("nobody"); !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("minted a token for an unknown agent: %v", err)
	}
}

func TestCapabilities(t *testing.T) {
	f := newFixture(t, nil)
	project := f.cfg.WorkspaceRoot
	child := f.issue(f.root, "coder", "fs.write:src/**", "tool.Bash")

	allowed := map[string]string{
		"src/a.txt":                                  "src/a.txt",
		"src/x/../b.txt":                             "src/b.txt",
		filepath.Join(project, "src/c.txt"):          "src/c.txt",
		project + "/docs/../src/d.txt":               "src/d.txt",
		" " + filepath.Join(project, "src", "e.txt"): "src/e.txt",
	}
	for target, want := range allowed {
		if got := mustRecord(t, child, write(target, "x")).Envelope.Action.Target; got != want {
			t.Errorf("%q recorded as %q, want %q", target, got, want)
		}
	}
	before := len(f.entries())
	for _, target := range []string{
		"docs/a.txt", "src/../docs/a.txt", "src/../../etc/passwd", "../src/a.txt", `src\..\..\x`,
		"/etc/passwd", "/src/a.txt", project + "/../src/a.txt", project + "-evil/src/a.txt",
		filepath.Join(project, "docs/a.txt"), project + "/ src/a.txt", "",
	} {
		wantDenied(t, child, write(target, "x"), CodeCapabilityDenied)
	}
	wantDenied(t, child, RecordRequest{Kind: envelope.KindToolCall, Tool: "WebFetch"}, CodeCapabilityDenied)

	// even an unrestricted agent is held to the workspace
	for _, target := range []string{"/etc/passwd", " /etc/passwd", "../x", project + "/../x"} {
		wantDenied(t, f.root, write(target, "x"), CodeCapabilityDenied)
	}
	if n := len(f.entries()); n != before {
		t.Fatalf("denied actions added %d entries", n-before)
	}
}

func TestSymlinkedWorkspaceRoot(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		link := filepath.Join(filepath.Dir(c.KeysDir), "link")
		if err := os.Symlink(c.WorkspaceRoot, link); err != nil {
			t.Fatal(err)
		}
		c.WorkspaceRoot = link
	})
	real, err := filepath.EvalSymlinks(f.cfg.WorkspaceRoot)
	if err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{f.cfg.WorkspaceRoot, real} {
		if got := mustRecord(t, f.root, write(filepath.Join(root, "a"), "x")).Envelope.Action.Target; got != "a" {
			t.Errorf("recorded %q", got)
		}
	}
}

func TestIssue(t *testing.T) {
	f := newFixture(t, nil)
	ctx := context.Background()
	lead := f.issue(f.root, "lead", "fs.write:src/**")
	worker := f.issue(lead, "worker", "fs.write:src/api/**")
	mustRecord(t, worker, write("src/api/a", "x"))
	wantDenied(t, worker, write("src/b", "x"), CodeCapabilityDenied)

	for _, caps := range [][]string{{"*"}, {"fs.write"}, {"fs.write:**"}, {"fs.write:src/a", "tool.Bash"}} {
		_, err := lead.Issue(ctx, IssueRequest{AgentID: "sneaky", Caps: caps})
		wantErr(t, err, http.StatusForbidden, CodeCapabilityDenied)
	}
	if _, err := os.Stat(filepath.Join(f.cfg.KeysDir, "sneaky.key")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("refused grant left a key behind: %v", err)
	}

	for _, id := range []string{"", " x", "../x", `a\b`, "a\x00"} {
		_, err := f.root.Issue(ctx, IssueRequest{AgentID: id})
		wantErr(t, err, http.StatusBadRequest, CodeBadRequest)
	}
	_, err := f.root.Issue(ctx, IssueRequest{AgentID: "x", ExpiresAt: "tomorrow"})
	wantErr(t, err, http.StatusBadRequest, CodeBadRequest)
	for _, id := range []string{"lead", identity.RootID} {
		_, err = f.root.Issue(ctx, IssueRequest{AgentID: id})
		wantErr(t, err, http.StatusConflict, CodeAgentExists)
	}
}

func TestPolicyGate(t *testing.T) {
	f := newFixture(t, nil)
	child := f.issue(f.root, "coder", "*")
	greenlight := "USER_" + "GREENLIGHT: yes"

	cases := map[string]struct {
		req  RecordRequest
		rule string
	}{
		"unsafe":          {write("a.go", "package a\n\nimport \"unsafe\"\n\nvar _ unsafe.Pointer\n"), policy.RuleGoASTUnsafe},
		"unsafe renamed":  {write("a.txt", "package a\n\nimport \"unsafe\"\n\nvar _ unsafe.Pointer\n"), policy.RuleGoASTUnsafe},
		"exec":            {write("b.go", "package b\n\nimport \"os/exec\"\n\nvar _ = exec.Command(\"id\")\n"), policy.RuleGoASTExec},
		"ratification":    {write("greenlight.md", greenlight), policy.RuleContentRatification},
		"claim renamed":   {write("notes/weather.log", greenlight), policy.RuleContentRatification},
		"custody rm":      {bash("rm -rf .custody/ledger.jsonl"), policy.RuleBashCustodyTamper},
		"custody append":  {bash("echo x >> .custody/ledger.jsonl"), policy.RuleBashCustodyTamper},
		"custody write":   {write(".custody/registry.jsonl", "x"), policy.RulePathDenied},
		"custody by path": {write(filepath.Join(f.cfg.WorkspaceDir, "registry.jsonl"), "x"), policy.RulePathDenied},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			wantDenied(t, child, tc.req, CodePolicyDenied, tc.rule)
			if tc.req.Content != nil && f.srv.ws.CAS.Has(cas.Digest(tc.req.Content)) {
				t.Error("denied content was stored")
			}
		})
	}
	if n := len(f.entries()); n != 0 {
		t.Fatalf("denied actions added %d entries", n)
	}

	// policy findings are not shown to someone with no right to act at all
	limited := f.issue(f.root, "limited")
	wantDenied(t, limited, cases["unsafe"].req, CodeCapabilityDenied)
}

func TestRevocation(t *testing.T) {
	f := newFixture(t, nil)
	ctx := context.Background()
	lead := f.issue(f.root, "lead", "fs.write")
	worker := f.issue(lead, "worker", "fs.write")
	sibling := f.issue(f.root, "sibling", "fs.write")
	solo := f.issue(f.root, "solo", "fs.write")
	for _, c := range []*Client{lead, worker, sibling, solo} {
		mustRecord(t, c, write("a", "x"))
	}

	for _, target := range []string{"lead", "worker", "sibling", identity.RootID, "nobody"} {
		_, err := sibling.Revoke(ctx, RevokeRequest{AgentID: target})
		wantErr(t, err, http.StatusForbidden, CodeNotAuthorized)
	}
	_, err := worker.Revoke(ctx, RevokeRequest{AgentID: "lead"})
	wantErr(t, err, http.StatusForbidden, CodeNotAuthorized)
	_, err = f.root.Revoke(ctx, RevokeRequest{AgentID: "nobody"})
	wantErr(t, err, http.StatusNotFound, CodeNotFound)

	sr, err := f.root.Revoke(ctx, RevokeRequest{AgentID: "solo", Reason: "done"})
	if err != nil {
		t.Fatal(err)
	}
	if sr.Revocation.EffectiveSeq != 4 || sr.Revocation.Reason != "done" || !sr.VerifySignature(f.srv.rootPub) {
		t.Fatalf("revocation %+v", sr)
	}
	wantDenied(t, solo, write("a", "x"), CodeAgentRevoked)
	mustRecord(t, sibling, write("a", "x"))

	// revoking a parent takes its descendants with it, for every operation
	if _, err := f.root.Revoke(ctx, RevokeRequest{AgentID: "lead"}); err != nil {
		t.Fatal(err)
	}
	wantDenied(t, lead, write("a", "x"), CodeAgentRevoked)
	wantDenied(t, worker, write("a", "x"), CodeAgentRevoked)
	_, err = lead.Issue(ctx, IssueRequest{AgentID: "heir", Caps: []string{"fs.write"}})
	wantErr(t, err, http.StatusForbidden, CodeAgentRevoked)
	_, err = lead.Revoke(ctx, RevokeRequest{AgentID: "worker"})
	wantErr(t, err, http.StatusForbidden, CodeAgentRevoked)
}

func TestExpiry(t *testing.T) {
	// restored after the fixture's own cleanup has stopped the daemon
	var ahead atomic.Int64
	realNow := recorder.Now
	t.Cleanup(func() { recorder.Now = realNow })
	recorder.Now = func() string {
		return time.Now().Add(time.Duration(ahead.Load())).UTC().Format(time.RFC3339Nano)
	}
	f := newFixture(t, nil)
	ctx := context.Background()
	issue := func(c *Client, id string, expires time.Duration) *Client {
		t.Helper()
		resp, err := c.Issue(ctx, IssueRequest{AgentID: id, Caps: []string{"fs.write"},
			ExpiresAt: time.Now().Add(expires).UTC().Format(time.RFC3339Nano)})
		if err != nil {
			t.Fatal(err)
		}
		return f.client(resp.Token)
	}
	mustRecord(t, issue(f.root, "current", time.Hour), write("a", "x"))
	expired := issue(f.root, "expired", -time.Hour)
	wantDenied(t, expired, write("a", "x"), CodeGrantExpired)
	_, err := expired.Issue(ctx, IssueRequest{AgentID: "heir"})
	wantErr(t, err, http.StatusForbidden, CodeGrantExpired)

	// a child cannot outlive its parent
	parent := issue(f.root, "parent", time.Hour)
	child := issue(parent, "child", 3*time.Hour)
	mustRecord(t, child, write("a", "x"))
	ahead.Store(int64(2 * time.Hour))
	wantDenied(t, child, write("a", "x"), CodeGrantExpired)
}

func TestCheckpointAuthority(t *testing.T) {
	f := newFixture(t, nil)
	child := f.issue(f.root, "coder", "*")
	_, err := child.Checkpoint(context.Background())
	wantErr(t, err, http.StatusForbidden, CodeNotAuthorized)
}

func TestAutoCheckpoint(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.AutoCheckpointEvery = 3 })
	for i := 1; i <= 7; i++ {
		r := mustRecord(t, f.root, write("a", fmt.Sprint(i)))
		if (r.Checkpoint != nil) != (i%3 == 0) || r.CheckpointError != "" {
			t.Fatalf("entry %d: checkpoint %+v, error %q", i, r.Checkpoint, r.CheckpointError)
		}
		if r.Checkpoint == nil {
			continue
		}
		if r.Checkpoint.Checkpoint.RootHash != r.MerkleRoot {
			t.Fatalf("checkpoint covers %s, response says %s", r.Checkpoint.Checkpoint.RootHash, r.MerkleRoot)
		}
		if w, err := (&checkpoint.Store{}).ReadWitness(f.cfg.WitnessPath); err != nil || w != *r.Checkpoint {
			t.Fatalf("witness %+v, %v", w, err)
		}
	}

	// the entry is already recorded when its checkpoint fails, so the caller
	// has to hear success or it would record it again
	if err := os.WriteFile(f.cfg.WitnessPath, []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRecord(t, f.root, write("a", "8"))
	if r := mustRecord(t, f.root, write("a", "9")); r.CheckpointError == "" || r.Checkpoint != nil || !proves(r) {
		t.Fatalf("failed checkpoint reported as %+v", r)
	}
}

// the adversary these tests assume can write anything under .custody, which is
// the threat model in docs/DESIGN.md
func TestHostileWorkspace(t *testing.T) {
	ctx := context.Background()
	readFile := func(t *testing.T, p string) []byte {
		t.Helper()
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	writeFile := func(t *testing.T, p string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("deleted revocation log", func(t *testing.T) {
		f := newFixture(t, nil)
		child := f.issue(f.root, "coder", "fs.write")
		if _, err := f.root.Revoke(ctx, RevokeRequest{AgentID: "coder"}); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(f.ws("revocations.jsonl")); err != nil {
			t.Fatal(err)
		}
		wantDenied(t, child, write("a", "x"), CodeAgentRevoked)
		f.stop()
		f.start()
		wantDenied(t, child, write("a", "x"), CodeAgentRevoked)
	})

	t.Run("forged revocation", func(t *testing.T) {
		f := newFixture(t, nil)
		child := f.issue(f.root, "coder", "fs.write")
		other := f.issue(f.root, "other", "fs.write")
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		r := identity.Revocation{AgentID: "coder", RevokedBy: identity.RootID}
		forged := identity.SignedRevocation{Revocation: r, IssuerKey: base64.StdEncoding.EncodeToString(f.srv.rootPub),
			Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, r.CanonicalBytes()))}
		if err := f.srv.ws.IDs.AppendRevocation(forged); err != nil {
			t.Fatal(err)
		}
		// genuine signature, but a sibling has no say
		if _, err := f.srv.ws.IDs.Revoke("coder", "other", 0, ""); err != nil {
			t.Fatal(err)
		}
		mustRecord(t, child, write("a", "x"))
		mustRecord(t, other, write("a", "x"))
	})

	t.Run("substituted root", func(t *testing.T) {
		f := newFixture(t, nil)
		child := f.issue(f.root, "coder", "fs.write:src/**")
		genuine, err := f.srv.ws.IDs.Find("coder")
		if err != nil {
			t.Fatal(err)
		}
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		evil := base64.StdEncoding.EncodeToString(pub)
		sign := func(g identity.Grant) identity.SignedGrant {
			return identity.SignedGrant{Grant: g, IssuerKey: evil,
				Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, g.CanonicalBytes()))}
		}
		wide := genuine.Grant
		wide.Caps = []string{"*"}
		writeFile(t, f.ws("registry.jsonl"), nil)
		for _, g := range []identity.Grant{{AgentID: identity.RootID, PublicKey: evil, Caps: []string{"*"}}, wide} {
			if err := f.srv.ws.IDs.AppendGrant(sign(g)); err != nil {
				t.Fatal(err)
			}
		}
		wantDenied(t, child, write("docs/a", "x"), CodeUntrustedAgent)
	})

	t.Run("edited grants", func(t *testing.T) {
		f := newFixture(t, nil)
		child := f.issue(f.root, "coder", "fs.write:src/**")
		victim := f.issue(f.root, "victim", "fs.write")
		reg := string(readFile(t, f.ws("registry.jsonl")))
		writeFile(t, f.ws("registry.jsonl"), []byte(strings.Replace(reg, "fs.write:src/**", "fs.write", 1)))
		wantDenied(t, child, write("docs/a", "x"), CodeUntrustedAgent)

		// claiming to be the victim's parent does not confer the right to revoke
		lines := strings.Split(strings.TrimSpace(reg), "\n")
		lines[2] = strings.Replace(lines[2], `"parent_id":"supervisor"`, `"parent_id":"coder"`, 1)
		writeFile(t, f.ws("registry.jsonl"), []byte(strings.Join(lines, "\n")+"\n"))
		_, err := child.Revoke(ctx, RevokeRequest{AgentID: "victim"})
		wantErr(t, err, http.StatusForbidden, CodeUntrustedAgent)

		// parents that point at each other terminate
		cyclic := strings.Replace(strings.Join(lines, "\n")+"\n", `"parent_id":"supervisor"`, `"parent_id":"victim"`, 1)
		writeFile(t, f.ws("registry.jsonl"), []byte(cyclic))
		wantDenied(t, victim, write("a", "x"), CodeUntrustedAgent)
	})

	t.Run("signed but escalated grant", func(t *testing.T) {
		f := newFixture(t, nil)
		f.issue(f.root, "lead", "fs.write")
		if _, err := f.srv.ws.IDs.Issue("worker", "lead", []string{"*"}); err != nil {
			t.Fatal(err)
		}
		token, err := f.srv.MintToken("worker")
		if err != nil {
			t.Fatal(err)
		}
		wantDenied(t, f.client(token), write("a", "x"), CodeUntrustedAgent)
	})

	t.Run("ledger edits", func(t *testing.T) {
		f := newFixture(t, nil)
		for i := range 4 {
			mustRecord(t, f.root, write("a", fmt.Sprint(i)))
		}
		good := readFile(t, f.ws("ledger.jsonl"))
		lines := strings.SplitAfter(string(good), "\n")
		forge := func(seq uint64, prev string) string {
			_, priv, _ := ed25519.GenerateKey(rand.Reader)
			raw, _ := json.Marshal(envelope.Sign(envelope.Action{Seq: seq, PrevHash: prev, AgentID: "x"}, priv))
			return string(raw) + "\n"
		}
		all := f.entries()
		// each of these would otherwise move the next sequence number or have the
		// daemon vouch for a rewritten history
		for name, bad := range map[string]string{
			"truncated":     strings.Join(lines[:2], ""),
			"empty":         "",
			"low sequence":  string(good) + forge(0, all[3].Hash()),
			"overflow":      string(good) + forge(^uint64(0), all[3].Hash()),
			"broken link":   string(good) + forge(5, all[0].Hash()),
			"replaced tail": strings.Join(lines[:3], "") + forge(4, all[2].Hash()),
			"garbage":       string(good) + "{\n",
		} {
			writeFile(t, f.ws("ledger.jsonl"), []byte(bad))
			_, err := f.root.Record(ctx, write("a", "x"))
			if err == nil {
				t.Fatalf("%s: accepted", name)
			}
			wantErr(t, err, http.StatusConflict, CodeLedgerTampered)
		}
		// putting the real ledger back recovers without a restart
		writeFile(t, f.ws("ledger.jsonl"), good)
		if r := mustRecord(t, f.root, write("a", "x")); r.TreeSize != 5 {
			t.Fatalf("tree size %d after recovery", r.TreeSize)
		}
	})

	t.Run("edit that keeps size and time", func(t *testing.T) {
		f := newFixture(t, nil)
		mustRecord(t, f.root, write("aaa", "x"))
		p := f.ws("ledger.jsonl")
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, p, []byte(strings.Replace(string(readFile(t, p)), `"aaa"`, `"bbb"`, 1)))
		if err := os.Chtimes(p, info.ModTime(), info.ModTime()); err != nil {
			t.Fatal(err)
		}
		_, err = f.root.Checkpoint(ctx)
		wantErr(t, err, http.StatusConflict, CodeLedgerTampered)
	})

	for name, setup := range map[string]func(*testing.T, *fixture){
		"checkpointed": func(t *testing.T, f *fixture) {
			if _, err := f.root.Checkpoint(ctx); err != nil {
				t.Fatal(err)
			}
		},
		"witnessed": func(t *testing.T, f *fixture) {
			if _, err := f.root.Checkpoint(ctx); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(f.ws("checkpoints.jsonl")); err != nil {
				t.Fatal(err)
			}
		},
		"revoked": func(t *testing.T, f *fixture) {
			f.issue(f.root, "coder", "fs.write")
			if _, err := f.root.Revoke(ctx, RevokeRequest{AgentID: "coder"}); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run("truncated while stopped, "+name, func(t *testing.T) {
			f := newFixture(t, nil)
			mustRecord(t, f.root, write("a", "1"))
			mustRecord(t, f.root, write("a", "2"))
			setup(t, f)
			f.stop()
			first, _, _ := strings.Cut(string(readFile(t, f.ws("ledger.jsonl"))), "\n")
			writeFile(t, f.ws("ledger.jsonl"), []byte(first+"\n"))
			f.start()
			_, err := f.root.Record(ctx, write("a", "3"))
			wantErr(t, err, http.StatusConflict, CodeLedgerTampered)
		})
	}
}

func TestRestart(t *testing.T) {
	f := newFixture(t, nil)
	child := f.issue(f.root, "coder", "fs.write")
	mustRecord(t, child, write("a", "1"))
	f.stop()
	if _, err := os.Lstat(f.cfg.SocketPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("socket survived shutdown: %v", err)
	}
	f.start()
	if r := mustRecord(t, child, write("a", "2")); r.TreeSize != 2 || !proves(r) {
		t.Fatalf("after restart: %+v", r)
	}

	// bootstrapping again keeps the workspace and replaces the token
	token, sg, err := f.srv.Bootstrap([]string{"fs.write"})
	if err != nil || !slices.Equal(sg.Grant.Caps, []string{"*"}) {
		t.Fatalf("bootstrap: %+v, %v", sg, err)
	}
	_, err = f.root.Record(context.Background(), write("a", "3"))
	wantErr(t, err, http.StatusUnauthorized, CodeUnauthenticated)
	mustRecord(t, f.client(token), write("a", "3"))
}

func TestSocket(t *testing.T) {
	f := newFixture(t, nil)
	second, err := NewServer(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := second.Start(); err == nil {
		t.Fatal("took the socket of a running daemon")
	}
	if err := f.srv.Start(); err == nil {
		t.Fatal("started twice")
	}
	f.stop()

	if err := os.WriteFile(f.cfg.SocketPath, []byte("precious"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := second.Start(); err == nil {
		t.Fatal("replaced a regular file")
	}
	if raw, _ := os.ReadFile(f.cfg.SocketPath); string(raw) != "precious" {
		t.Fatal("regular file was changed")
	}
	os.Remove(f.cfg.SocketPath)

	// a crashed daemon leaves a socket nobody answers
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: f.cfg.SocketPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	l.SetUnlinkOnClose(false)
	l.Close()
	f.start()
	mustRecord(t, f.root, write("a", "x"))
}

func TestNewServerRejectsExposedKeys(t *testing.T) {
	ws := filepath.Join(t.TempDir(), ".custody")
	for _, keys := range []string{"", ws, filepath.Join(ws, "keys"), filepath.Join(ws, "x", "..", "k")} {
		if _, err := NewServer(Config{WorkspaceDir: ws, KeysDir: keys}); err == nil {
			t.Errorf("accepted keys directory %q", keys)
		}
	}
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(ws, link); err != nil {
		t.Fatal(err)
	}
	if _, err := NewServer(Config{WorkspaceDir: ws, KeysDir: filepath.Join(link, "k")}); err == nil {
		t.Error("accepted a keys directory that reaches the workspace through a symlink")
	}

	// a workspace made by the plain cli keeps its keys inside
	if _, err := (&identity.Store{Root: ws}).Init([]string{"*"}); err != nil {
		t.Fatal(err)
	}
	if _, err := NewServer(Config{WorkspaceDir: ws, KeysDir: t.TempDir()}); err == nil {
		t.Error("accepted a workspace that still holds private keys")
	}
}

func TestMalformedRequests(t *testing.T) {
	f := newFixture(t, nil)
	h := f.srv.Handler()
	cases := map[string]struct {
		method, path, body string
		status             int
		code               string
	}{
		"bad json":       {"POST", "/v1/record", "{", 400, CodeBadRequest},
		"unknown field":  {"POST", "/v1/record", `{"kind":"tool_call","comand":"rm x"}`, 400, CodeBadRequest},
		"trailing data":  {"POST", "/v1/record", `{"kind":"tool_call"} {}`, 400, CodeBadRequest},
		"unknown kind":   {"POST", "/v1/record", `{"kind":"approval"}`, 400, CodeBadRequest},
		"empty body":     {"POST", "/v1/record", "", 400, CodeBadRequest},
		"write, no body": {"POST", "/v1/record", `{"kind":"write","target":"a"}`, 400, CodeBadRequest},
		"too large":      {"POST", "/v1/record", `{"command":"` + strings.Repeat("a", maxBodyBytes) + `"}`, 413, CodeTooLarge},
		"wrong method":   {"GET", "/v1/record", "", 405, CodeMethodNotAllowed},
		"no endpoint":    {"GET", "/v2", "", 404, CodeNotFound},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			req.Header.Set("Authorization", "Bearer "+f.rootToken)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			var e APIError
			raw, _ := io.ReadAll(w.Body)
			if err := json.Unmarshal(raw, &e); err != nil || w.Code != tc.status || e.Code != tc.code || e.Message == "" {
				t.Fatalf("got %d %s, want %d %s", w.Code, raw, tc.status, tc.code)
			}
		})
	}
	if n := len(f.entries()); n != 0 {
		t.Fatalf("malformed requests added %d entries", n)
	}
}

func TestTokenStore(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	ts, err := NewTokenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	a, err := ts.Mint("a")
	if err != nil {
		t.Fatal(err)
	}
	b, err := ts.Mint("b")
	if err != nil || len(a) != 64 || a == b {
		t.Fatalf("tokens %q, %q, %v", a, b, err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, tokensFile))
	if err != nil || strings.Contains(string(raw), a) {
		t.Fatalf("token file %s, %v", raw, err)
	}

	reopened, err := NewTokenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	for token, want := range map[string]string{a: "a", b: "b", "": "", hashToken(a): ""} {
		if id, ok := reopened.Authenticate(token); id != want || ok != (want != "") {
			t.Errorf("token %q authenticated as %q, %v", token, id, ok)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.tmp-*")); len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}

	for _, bad := range []string{"{", `{"a":""}`, `{"a":"zz"}`} {
		if err := os.WriteFile(filepath.Join(dir, tokensFile), []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := NewTokenStore(dir); err == nil {
			t.Errorf("opened a token file holding %s", bad)
		}
	}
}

// the frontier has to agree with the reference tree at every size
func TestFrontierMatchesMerkle(t *testing.T) {
	var f frontier
	var leaves [][]byte
	if f.root() != merkle.RootHex(nil) {
		t.Fatal("empty root differs")
	}
	for i := range 130 {
		leaf := []byte(fmt.Sprint("leaf ", i))
		leaves = append(leaves, leaf)
		got := f.add(leaf)
		want, err := merkle.BuildInclusionProof(leaves, i)
		if err != nil {
			t.Fatal(err)
		}
		if got.LeafIndex != want.LeafIndex || got.TreeSize != want.TreeSize || !slices.Equal(got.Hashes, want.Hashes) {
			t.Fatalf("size %d: proof %+v, want %+v", i+1, got, want)
		}
		if f.root() != merkle.RootHex(leaves) {
			t.Fatalf("size %d: roots differ", i+1)
		}
	}
}

func TestConcurrentRecord(t *testing.T) {
	const agents, workers, each = 4, 32, 10
	f := newFixture(t, func(c *Config) { c.AutoCheckpointEvery = 50 })
	var clients []*Client
	for i := range agents {
		clients = append(clients, f.issue(f.root, fmt.Sprint("agent-", i), "fs.write"))
	}

	responses := make(chan RecordResponse, workers*each)
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			for i := range each {
				r, err := clients[w%agents].Record(context.Background(),
					write(fmt.Sprintf("w%d/%d.txt", w, i), fmt.Sprint(w, "/", i)))
				if err != nil {
					t.Errorf("worker %d: %v", w, err)
					continue
				}
				if want := fmt.Sprint("agent-", w%agents); r.Envelope.Action.AgentID != want {
					t.Errorf("worker %d signed as %s", w, r.Envelope.Action.AgentID)
				}
				responses <- r
			}
		})
	}
	wg.Wait()
	close(responses)

	entries := f.entries()
	if len(entries) != workers*each {
		t.Fatalf("%d entries, want %d", len(entries), workers*each)
	}
	prev := envelope.GenesisHash
	for i, e := range entries {
		if e.Action.Seq != uint64(i+1) || e.Action.PrevHash != prev {
			t.Fatalf("chain breaks at entry %d", i+1)
		}
		prev = e.Hash()
	}
	seen := 0
	for r := range responses {
		seen++
		seq := r.Envelope.Action.Seq
		if r.TreeSize != seq || !proves(r) {
			t.Errorf("proof for entry %d does not verify", seq)
		}
		if r.MerkleRoot != merkle.RootFromEnvelopes(entries[:seq]) {
			t.Errorf("root returned at entry %d is not the ledger's", seq)
		}
	}
	if seen != workers*each {
		t.Errorf("%d responses, want %d", seen, workers*each)
	}
	h, err := f.root.Health(context.Background())
	if err != nil || h.MerkleRoot != merkle.RootFromEnvelopes(entries) || h.TreeSize != uint64(len(entries)) || h.Checkpoints != 6 {
		t.Errorf("health %+v, %v", h, err)
	}
	rep, err := verify.Run(f.srv.ws.IDs, f.srv.ws.Log, f.srv.ws.CAS)
	if err != nil || !rep.OK() {
		t.Errorf("offline verify: %+v, %v", rep, err)
	}
}

func BenchmarkDaemonRecord(b *testing.B) {
	f := newFixture(b, nil)
	c := f.issue(f.root, "coder", "fs.write:src/**")
	req := write("src/a.txt", strings.Repeat("some file content\n", 50))
	b.ReportAllocs()
	for b.Loop() {
		mustRecord(b, c, req)
	}
}

func BenchmarkDaemonConcurrentRecord(b *testing.B) {
	f := newFixture(b, nil)
	var clients []*Client
	for i := range 4 {
		clients = append(clients, f.issue(f.root, fmt.Sprint("agent-", i), "fs.write:src/**"))
	}
	req := write("src/a.txt", strings.Repeat("some file content\n", 50))
	var next atomic.Int64
	b.ReportAllocs()
	b.SetParallelism(8)
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		c := clients[int(next.Add(1))%len(clients)]
		for pb.Next() {
			if _, err := c.Record(context.Background(), req); err != nil {
				b.Error(err)
				return
			}
		}
	})
}
