// package signer is the daemon that holds agent keys so that agents do not
//
// an agent presents a bearer token and describes an action. the daemon decides
// whether that agent may take it, and only then signs with a key the agent
// never sees. a stolen token can be replaced and is worth only what policy
// allows; a stolen key is worth everything the agent will ever be allowed
//
// the workspace is assumed hostile: agents can write to it. the daemon's trust
// starts from KeysDir instead. the root key there says which registry is
// genuine, and revocations are mirrored there so that deleting the public log
// does not reinstate anyone. the ledger is checked against what the daemon last
// saw before anything is chained onto it
//
// two limits. KeysDir must really be out of the agents' reach: file modes do
// not separate two processes of one user, so an agent running as the daemon's
// user needs a sandbox that hides the directory. and one daemon at a time
// should serve a workspace, because the ledger has no lock between processes
package signer

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/angadv12/custody/internal/checkpoint"
	"github.com/angadv12/custody/internal/envelope"
	"github.com/angadv12/custody/internal/identity"
	"github.com/angadv12/custody/internal/merkle"
	"github.com/angadv12/custody/internal/policy"
	"github.com/angadv12/custody/internal/recorder"
	"github.com/angadv12/custody/internal/workspace"
)

// error codes are stable identifiers, like the verifier's rule names
const (
	CodeUnauthenticated  = "unauthenticated"
	CodeImpersonation    = "impersonation_denied"
	CodeUntrustedAgent   = "untrusted_agent"
	CodeGrantExpired     = "grant_expired"
	CodeAgentRevoked     = "agent_revoked"
	CodeCapabilityDenied = "capability_denied"
	CodePolicyDenied     = "policy_denied"
	CodeNotAuthorized    = "not_authorized"
	CodeBadRequest       = "bad_request"
	CodeTooLarge         = "request_too_large"
	CodeNotFound         = "not_found"
	CodeMethodNotAllowed = "method_not_allowed"
	CodeAgentExists      = "agent_exists"
	CodeLedgerTampered   = "ledger_tampered"
	CodeInternal         = "internal"
)

const (
	maxBodyBytes = 16 << 20

	// maxChain is the verifier's delegation limit. signing for a deeper agent
	// would produce entries the verifier rejects
	maxChain = 64
)

// Config says where a daemon's state lives and what it enforces
type Config struct {
	// WorkspaceDir is the .custody directory: registry, ledger, objects,
	// revocations and checkpoints. it never holds a private key
	WorkspaceDir string
	// KeysDir holds private keys and token hashes, and must be outside
	// WorkspaceDir
	KeysDir string
	// WorkspaceRoot is the project directory. when set, absolute targets are
	// made relative to it and ones outside it are denied
	WorkspaceRoot string
	// SocketPath is the unix socket to serve on, created 0600
	SocketPath string
	// WitnessPath is an optional copy of the latest checkpoint, kept outside
	// the workspace
	WitnessPath string
	// AutoCheckpointEvery mints a checkpoint each time the ledger reaches a
	// multiple of this many entries. zero turns it off
	AutoCheckpointEvery uint64
	// Policy defaults to policy.DefaultConfig
	Policy *policy.Engine
}

// HealthResponse summarizes the workspace
type HealthResponse struct {
	Status      string `json:"status"`
	TreeSize    uint64 `json:"tree_size"`
	MerkleRoot  string `json:"merkle_root"`
	Agents      int    `json:"agents"`
	Revocations int    `json:"revocations"`
	Checkpoints int    `json:"checkpoints"`
}

// RecordRequest describes an action to sign. AgentID may be left empty; if it
// is set it has to name the caller
//
// a nil Content means the action carries none, and an empty one is an empty
// file, so the field must not be omitempty
type RecordRequest struct {
	AgentID string `json:"agent_id,omitempty"`
	Kind    string `json:"kind"`
	Tool    string `json:"tool,omitempty"`
	Target  string `json:"target,omitempty"`
	Command string `json:"command,omitempty"`
	Content []byte `json:"content"`
}

// RecordResponse is the signed entry and the proof that the tree with
// MerkleRoot contains it
//
// CheckpointError reports an automatic checkpoint that failed. the entry is in
// the ledger by then, so it is not an error for the request: a caller that
// retried would record the action twice
type RecordResponse struct {
	Envelope        envelope.Envelope            `json:"envelope"`
	MerkleRoot      string                       `json:"merkle_root"`
	TreeSize        uint64                       `json:"tree_size"`
	InclusionProof  merkle.InclusionProof        `json:"inclusion_proof"`
	Checkpoint      *checkpoint.SignedCheckpoint `json:"checkpoint,omitempty"`
	CheckpointError string                       `json:"checkpoint_error,omitempty"`
}

// IssueRequest names a new agent and what the caller delegates to it
type IssueRequest struct {
	AgentID   string   `json:"agent_id"`
	Caps      []string `json:"caps"`
	ExpiresAt string   `json:"expires_at,omitempty"`
}

// IssueResponse holds the only copy of the new agent's token
type IssueResponse struct {
	Grant identity.SignedGrant `json:"grant"`
	Token string               `json:"token"`
}

// RevokeRequest names a descendant of the caller
type RevokeRequest struct {
	AgentID string `json:"agent_id"`
	Reason  string `json:"reason,omitempty"`
}

// RevokeResponse is the signed revocation
type RevokeResponse struct {
	Revocation identity.SignedRevocation `json:"revocation"`
}

// CheckpointResponse is the signed checkpoint
type CheckpointResponse struct {
	Checkpoint checkpoint.SignedCheckpoint `json:"checkpoint"`
}

// Server is the signing daemon for one workspace
type Server struct {
	cfg         Config
	roots       []string // WorkspaceRoot as given and with symlinks resolved
	ws          *workspace.Workspace
	mirror      *identity.Store // KeysDir's own copy of the revocation log
	checkpoints *checkpoint.Store
	tokens      *TokenStore
	policy      *policy.Engine

	// mu serializes every read and change of workspace state, so a decision and
	// the append it allows see the same ledger
	mu      sync.Mutex
	rootPub ed25519.PublicKey // nil until the workspace is bootstrapped
	state   ledgerState

	runMu  sync.Mutex
	http   *http.Server
	served chan error
}

// NewServer opens a daemon over a workspace, which need not exist yet
func NewServer(cfg Config) (*Server, error) {
	if cfg.WorkspaceDir == "" || cfg.KeysDir == "" {
		return nil, errors.New("signer: WorkspaceDir and KeysDir are required")
	}
	if inside, err := within(cfg.WorkspaceDir, cfg.KeysDir); err != nil {
		return nil, err
	} else if inside {
		return nil, fmt.Errorf("signer: keys directory %s is inside the workspace %s", cfg.KeysDir, cfg.WorkspaceDir)
	}
	if left, _ := filepath.Glob(filepath.Join(cfg.WorkspaceDir, "keys", "*.key")); len(left) > 0 {
		return nil, fmt.Errorf("signer: workspace still holds private keys, such as %s; move them to %s", left[0], cfg.KeysDir)
	}

	s := &Server{
		cfg:         cfg,
		ws:          workspace.Open(cfg.WorkspaceDir),
		mirror:      &identity.Store{Root: cfg.KeysDir},
		checkpoints: &checkpoint.Store{Path: filepath.Join(cfg.WorkspaceDir, "checkpoints.jsonl")},
		policy:      cfg.Policy,
	}
	s.ws.IDs.KeysDir = cfg.KeysDir

	var err error
	if s.policy == nil {
		if s.policy, err = policy.New(policy.DefaultConfig()); err != nil {
			return nil, err
		}
	}
	if s.tokens, err = NewTokenStore(cfg.KeysDir); err != nil {
		return nil, err
	}
	if cfg.WorkspaceRoot != "" {
		abs, err := filepath.Abs(cfg.WorkspaceRoot)
		if err != nil {
			return nil, err
		}
		s.roots = []string{abs}
		if real, err := filepath.EvalSymlinks(abs); err == nil && real != abs {
			s.roots = append(s.roots, real)
		}
	}
	if err := s.loadRootKey(); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	return s, nil
}

func (s *Server) loadRootKey() error {
	priv, err := s.ws.IDs.LoadPrivate(identity.RootID)
	if err != nil {
		return err
	}
	s.rootPub, _ = priv.Public().(ed25519.PublicKey)
	return nil
}

// Bootstrap creates the workspace if it does not exist and returns a new
// supervisor token, which replaces any earlier one. rootCaps apply only to a
// new workspace; an existing one keeps the root grant it has
func (s *Server) Bootstrap(rootCaps []string) (supervisorToken string, sg identity.SignedGrant, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	grants, err := s.ws.IDs.All()
	if err != nil {
		return "", identity.SignedGrant{}, err
	}
	if len(grants) == 0 {
		if _, err := s.ws.IDs.Init(rootCaps); err != nil {
			return "", identity.SignedGrant{}, err
		}
	}
	if err := s.loadRootKey(); err != nil {
		return "", identity.SignedGrant{}, fmt.Errorf("signer: root key: %w", err)
	}
	byID, err := s.grants()
	if err != nil {
		return "", identity.SignedGrant{}, err
	}
	chain, err := s.trustChain(identity.RootID, byID)
	if err != nil {
		return "", identity.SignedGrant{}, err
	}
	token, err := s.tokens.Mint(identity.RootID)
	if err != nil {
		return "", identity.SignedGrant{}, err
	}
	return token, chain[0], nil
}

// MintToken returns a new token for an agent already in the registry, replacing
// the one it had
func (s *Server) MintToken(agentID string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.ws.IDs.Find(agentID); err != nil {
		return "", err
	}
	return s.tokens.Mint(agentID)
}

// Start listens on the socket and serves in the background until Shutdown
func (s *Server) Start() error {
	s.runMu.Lock()
	defer s.runMu.Unlock()
	if s.http != nil {
		return errors.New("signer: already started")
	}
	if s.cfg.SocketPath == "" {
		return errors.New("signer: SocketPath is required")
	}
	if err := os.MkdirAll(filepath.Dir(s.cfg.SocketPath), 0o700); err != nil {
		return err
	}
	if err := removeStaleSocket(s.cfg.SocketPath); err != nil {
		return err
	}
	l, err := net.Listen("unix", s.cfg.SocketPath)
	if err != nil {
		return err
	}
	if err := os.Chmod(s.cfg.SocketPath, 0o600); err != nil {
		l.Close()
		return err
	}

	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
	}
	served := make(chan error, 1)
	s.http, s.served = srv, served
	go func() {
		err := srv.Serve(l)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		} else {
			log.Printf("custody signer: stopped serving: %v", err)
		}
		served <- err
	}()
	return nil
}

// removeStaleSocket clears what a crashed daemon left behind. it touches only a
// socket that nobody answers: anything else at the path is a mistake in the
// config or a daemon that is still running
func removeStaleSocket(p string) error {
	info, err := os.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&fs.ModeSocket == 0 {
		return fmt.Errorf("signer: %s exists and is not a socket", p)
	}
	if conn, err := net.DialTimeout("unix", p, time.Second); err == nil {
		conn.Close()
		return fmt.Errorf("signer: another daemon is serving %s", p)
	}
	return os.Remove(p)
}

// Shutdown stops accepting, waits for requests in flight and removes the
// socket. when ctx ends first the remaining connections are cut
func (s *Server) Shutdown(ctx context.Context) error {
	s.runMu.Lock()
	defer s.runMu.Unlock()
	if s.http == nil {
		return nil
	}
	// closing the listener is what unlinks the socket. removing the path again
	// afterwards could delete the socket of a daemon that has since replaced us
	err := s.http.Shutdown(ctx)
	if err != nil {
		s.http.Close()
	}
	err = errors.Join(err, <-s.served)
	s.http, s.served = nil, nil
	return err
}

// Handler returns the api without a listener
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/v1/health", method(http.MethodGet, func(w http.ResponseWriter, _ *http.Request) {
		resp, err := s.health()
		respond(w, resp, err)
	}))
	mux.Handle("/v1/record", method(http.MethodPost, authed(s, s.record)))
	mux.Handle("/v1/issue", method(http.MethodPost, authed(s, s.issue)))
	mux.Handle("/v1/revoke", method(http.MethodPost, authed(s, s.revoke)))
	mux.Handle("/v1/checkpoint", method(http.MethodPost, authed(s, s.checkpoint)))
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		respond(w, nil, refuse(http.StatusNotFound, CodeNotFound, "no such endpoint"))
	})
	return mux
}

func method(want string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != want {
			w.Header().Set("Allow", want)
			respond(w, nil, refuse(http.StatusMethodNotAllowed, CodeMethodNotAllowed, "use %s", want))
			return
		}
		next(w, r)
	}
}

// authed adapts an operation to http. the caller is always the agent the token
// names, never one the body claims, and no body is read without a valid token
func authed[Req, Resp any](s *Server, op func(caller string, req Req) (Resp, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		caller, ok := "", false
		if strings.EqualFold(scheme, "Bearer") {
			caller, ok = s.tokens.Authenticate(strings.TrimSpace(token))
		}
		if !ok {
			w.Header().Set("WWW-Authenticate", "Bearer")
			respond(w, nil, refuse(http.StatusUnauthorized, CodeUnauthenticated, "missing or invalid bearer token"))
			return
		}
		var req Req
		if err := decode(http.MaxBytesReader(w, r.Body, maxBodyBytes), &req); err != nil {
			respond(w, nil, err)
			return
		}
		resp, err := op(caller, req)
		respond(w, resp, err)
	}
}

// decode reads one json value. an unknown field is refused, because a
// misspelled "command" that was silently dropped would skip the shell policy
func decode(r io.Reader, v any) error {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	if err == nil {
		if _, err = dec.Token(); err == nil {
			err = errors.New("trailing data after the request")
		}
	}
	var tooLarge *http.MaxBytesError
	switch {
	case errors.Is(err, io.EOF): // the end after one value, or an empty body
		return nil
	case errors.As(err, &tooLarge):
		return refuse(http.StatusRequestEntityTooLarge, CodeTooLarge, "request exceeds %d bytes", tooLarge.Limit)
	default:
		return refuse(http.StatusBadRequest, CodeBadRequest, "invalid request: %v", err)
	}
}

func refuse(status int, code, format string, args ...any) *APIError {
	return &APIError{StatusCode: status, Code: code, Message: fmt.Sprintf(format, args...)}
}

func deny(code, format string, args ...any) *APIError {
	return refuse(http.StatusForbidden, code, format, args...)
}

// respond writes the result. an unexpected error goes to the daemon's log and
// not to the agent, since it can name paths under KeysDir
func respond(w http.ResponseWriter, v any, err error) {
	status := http.StatusOK
	if err != nil {
		var e *APIError
		if !errors.As(err, &e) {
			log.Printf("custody signer: %v", err)
			e = refuse(http.StatusInternalServerError, CodeInternal, "internal error; see the daemon's log")
		}
		status, v = e.StatusCode, e
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v) // a client that hung up is not our error
}

func (s *Server) health() (HealthResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.syncLedger(); err != nil {
		return HealthResponse{}, err
	}
	byID, err := s.grants()
	if err != nil {
		return HealthResponse{}, err
	}
	revs, err := s.ws.IDs.Revocations()
	if err != nil {
		return HealthResponse{}, err
	}
	cps, err := s.checkpoints.All()
	if err != nil {
		return HealthResponse{}, err
	}
	return HealthResponse{
		Status:      "ok",
		TreeSize:    s.state.tree.size,
		MerkleRoot:  s.state.tree.root(),
		Agents:      len(byID),
		Revocations: len(revs),
		Checkpoints: len(cps),
	}, nil
}

func (s *Server) record(caller string, req RecordRequest) (RecordResponse, error) {
	var none RecordResponse
	if req.AgentID != "" && req.AgentID != caller {
		return none, deny(CodeImpersonation, "token belongs to %q, not %q", caller, req.AgentID)
	}
	// the verifier asks no capability of a kind it does not know, so signing one
	// would let an agent with no authority put any claim it likes in the ledger
	if req.Kind != envelope.KindWrite && req.Kind != envelope.KindToolCall {
		return none, refuse(http.StatusBadRequest, CodeBadRequest, "unknown action kind %q", req.Kind)
	}

	// reading a large file takes time and needs no shared state, so policy runs
	// before the lock. its verdict still ranks after identity and capability
	target, targetErr := s.normalizeTarget(req.Target)
	var verdict policy.Verdict
	if targetErr == nil {
		verdict = s.policy.Evaluate(policy.ActionInput{
			AgentID: caller, Kind: req.Kind, Tool: req.Tool,
			Target: target, Command: req.Command, Content: req.Content,
		})
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now := recorder.Now()
	auth, err := s.authorize(caller, now)
	if err != nil {
		return none, err
	}
	if targetErr != nil {
		return none, deny(CodeCapabilityDenied, "%v", targetErr)
	}
	grant := auth.chain[0].Grant
	if base, scope := requiredCap(req.Kind, req.Tool, target); base != "" &&
		!identity.CapAllowedTarget(grant.Caps, base, scope) {
		return none, deny(CodeCapabilityDenied, "%q does not hold %s", caller, strings.TrimSuffix(base+":"+scope, ":"))
	}
	if !verdict.Allowed {
		e := deny(CodePolicyDenied, "policy denied the action")
		e.Violations = verdict.Violations
		return none, e
	}
	// the verifier rejects a write with no digest, and the entry could never be
	// taken back out
	if req.Kind == envelope.KindWrite && req.Content == nil {
		return none, refuse(http.StatusBadRequest, CodeBadRequest, "a write needs content")
	}

	priv, err := s.ws.IDs.LoadPrivate(caller)
	if err != nil {
		return none, err
	}
	digest := ""
	if req.Content != nil {
		if digest, err = s.ws.CAS.Put(req.Content); err != nil {
			return none, err
		}
	}
	env := envelope.Sign(envelope.Action{
		Seq:       s.state.tree.size + 1,
		AgentID:   caller,
		Kind:      req.Kind,
		Tool:      req.Tool,
		Target:    target,
		Digest:    digest,
		PrevHash:  s.state.head,
		Timestamp: now,
	}, priv)
	if env.SignerKey != grant.PublicKey {
		return none, fmt.Errorf("stored key for %q is not the one in its grant", caller)
	}
	proof, err := s.appendEntry(env)
	if err != nil {
		return none, err
	}

	resp := RecordResponse{
		Envelope:       env,
		MerkleRoot:     s.state.tree.root(),
		TreeSize:       s.state.tree.size,
		InclusionProof: proof,
	}
	if n := s.cfg.AutoCheckpointEvery; n > 0 && resp.TreeSize%n == 0 {
		if sc, err := s.mintCheckpoint(now); err != nil {
			log.Printf("custody signer: checkpoint at %d entries: %v", resp.TreeSize, err)
			resp.CheckpointError = "automatic checkpoint failed; see the daemon's log"
		} else {
			resp.Checkpoint = &sc
		}
	}
	return resp, nil
}

// requiredCap maps an action onto the capability and target it needs, as the
// verifier does
func requiredCap(kind, tool, target string) (base, scope string) {
	switch {
	case kind == envelope.KindWrite:
		return "fs.write", target
	case tool != "":
		return "tool." + tool, ""
	}
	return "", ""
}

// normalizeTarget returns the one form of a target that is checked, evaluated
// and recorded. with a workspace root set the result is always relative to it
//
// the path is normalized before asking whether it is absolute. " /etc/passwd"
// is not absolute as given, but is by the time a capability is matched
func (s *Server) normalizeTarget(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	clean, err := identity.NormalizeTarget(raw)
	if err != nil {
		return "", err
	}
	if len(s.roots) == 0 || !path.IsAbs(clean) {
		return clean, nil
	}
	for _, root := range s.roots {
		rel, err := filepath.Rel(root, filepath.FromSlash(clean))
		if err != nil || !filepath.IsLocal(rel) {
			continue
		}
		rel = filepath.ToSlash(rel)
		// dropping the root can expose an outer space that names another file
		// once trimmed
		if again, err := identity.NormalizeTarget(rel); err != nil || again != rel {
			return "", fmt.Errorf("target %q is ambiguous", raw)
		}
		return rel, nil
	}
	return "", fmt.Errorf("target %q is outside the workspace", raw)
}

func (s *Server) issue(parent string, req IssueRequest) (IssueResponse, error) {
	var none IssueResponse
	if id := req.AgentID; id == "" || strings.TrimSpace(id) != id || strings.ContainsAny(id, "/\\\x00") {
		return none, refuse(http.StatusBadRequest, CodeBadRequest, "invalid agent id %q", id)
	}
	if req.ExpiresAt != "" {
		if _, err := time.Parse(time.RFC3339Nano, req.ExpiresAt); err != nil {
			return none, refuse(http.StatusBadRequest, CodeBadRequest, "invalid expires_at: %v", err)
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	auth, err := s.authorize(parent, recorder.Now())
	if err != nil {
		return none, err
	}
	// the verifier enforces this too. refusing here means the escalation is
	// never signed at all
	if !identity.CapsCover(auth.chain[0].Grant.Caps, req.Caps) {
		return none, deny(CodeCapabilityDenied, "requested capabilities exceed those held by %q", parent)
	}
	if len(auth.chain) >= maxChain {
		return none, deny(CodeNotAuthorized, "%q is at the delegation depth limit", parent)
	}
	if _, ok := auth.byID[req.AgentID]; ok {
		return none, refuse(http.StatusConflict, CodeAgentExists, "agent %q already exists", req.AgentID)
	}
	sg, err := s.ws.IDs.IssueWithOptions(req.AgentID, parent, req.Caps, identity.IssueOptions{ExpiresAt: req.ExpiresAt})
	if err != nil {
		return none, err
	}
	token, err := s.tokens.Mint(req.AgentID)
	if err != nil {
		return none, err
	}
	return IssueResponse{Grant: sg, Token: token}, nil
}

func (s *Server) revoke(revoker string, req RevokeRequest) (RevokeResponse, error) {
	var none RevokeResponse
	s.mu.Lock()
	defer s.mu.Unlock()
	auth, err := s.authorize(revoker, recorder.Now())
	if err != nil {
		return none, err
	}
	if !identity.IsAncestor(revoker, req.AgentID, auth.byID) {
		return none, deny(CodeNotAuthorized, "%q is not an ancestor of %q", revoker, req.AgentID)
	}
	// the root is above ids nobody issued. a mistyped name must not look like a
	// revocation that worked
	if _, ok := auth.byID[req.AgentID]; !ok {
		return none, refuse(http.StatusNotFound, CodeNotFound, "no agent %q", req.AgentID)
	}
	// IsAncestor only follows names. a registry edited to claim a parent has to
	// fail here, except for the root, which is above everyone regardless
	if revoker != identity.RootID {
		if _, err := s.trustChain(req.AgentID, auth.byID); err != nil {
			return none, err
		}
	}
	sr, err := s.ws.IDs.Revoke(req.AgentID, revoker, s.state.tree.size, req.Reason)
	if err != nil {
		return none, err
	}
	if err := s.mirror.AppendRevocation(sr); err != nil {
		return none, err
	}
	return RevokeResponse{Revocation: sr}, nil
}

func (s *Server) checkpoint(caller string, _ struct{}) (CheckpointResponse, error) {
	if caller != identity.RootID {
		return CheckpointResponse{}, deny(CodeNotAuthorized, "only %s may checkpoint", identity.RootID)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := recorder.Now()
	if _, err := s.authorize(caller, now); err != nil {
		return CheckpointResponse{}, err
	}
	sc, err := s.mintCheckpoint(now)
	return CheckpointResponse{Checkpoint: sc}, err
}

// mintCheckpoint signs the ledger on disk after confirming it is still the one
// the daemon built. the caller holds mu
func (s *Server) mintCheckpoint(now string) (checkpoint.SignedCheckpoint, error) {
	var none checkpoint.SignedCheckpoint
	entries, err := s.ws.Log.All()
	if err != nil {
		return none, err
	}
	if merkle.RootFromEnvelopes(entries) != s.state.tree.root() {
		return none, tampered("entries on disk differ from the ones recorded")
	}
	priv, err := s.ws.IDs.LoadPrivate(identity.RootID)
	if err != nil {
		return none, err
	}
	sc, err := s.checkpoints.Mint(entries, priv, now)
	if err == nil && s.cfg.WitnessPath != "" {
		err = s.checkpoints.WriteWitness(s.cfg.WitnessPath, sc)
	}
	if errors.Is(err, checkpoint.ErrRollback) {
		return none, tampered("%v", err)
	}
	if err != nil {
		return none, err
	}
	return sc, nil
}

// authority is what the registry says about a caller, already verified. chain
// runs from the caller to the root
type authority struct {
	chain []identity.SignedGrant
	byID  map[string]identity.SignedGrant
}

// authorize establishes that a caller may act at the next ledger position: its
// chain is genuine, nothing in it has expired and nobody in it is revoked. it
// brings the ledger state up to date first. the caller holds mu
func (s *Server) authorize(id, now string) (authority, error) {
	if err := s.syncLedger(); err != nil {
		return authority{}, err
	}
	byID, err := s.grants()
	if err != nil {
		return authority{}, err
	}
	chain, err := s.trustChain(id, byID)
	if err != nil {
		return authority{}, err
	}
	for _, sg := range chain {
		if expired, _ := identity.GrantExpired(sg.Grant, now); expired {
			return authority{}, deny(CodeGrantExpired, "grant of %q expired at %s", sg.Grant.AgentID, sg.Grant.ExpiresAt)
		}
	}
	if err := s.checkRevoked(chain, s.state.tree.size+1); err != nil {
		return authority{}, err
	}
	return authority{chain: chain, byID: byID}, nil
}

// grants indexes the registry. the first grant for an id wins, as it does for
// the verifier
func (s *Server) grants() (map[string]identity.SignedGrant, error) {
	all, err := s.ws.IDs.All()
	if err != nil {
		return nil, err
	}
	byID := make(map[string]identity.SignedGrant, len(all))
	for _, sg := range all {
		if _, dup := byID[sg.Grant.AgentID]; !dup {
			byID[sg.Grant.AgentID] = sg
		}
	}
	return byID, nil
}

// trustChain verifies every grant from id to the root and returns them in that
// order
//
// the root must carry the key held in KeysDir. being self signed proves nothing
// when the registry is writable: an agent could put its own root there and
// grant itself everything
func (s *Server) trustChain(id string, byID map[string]identity.SignedGrant) ([]identity.SignedGrant, error) {
	var chain []identity.SignedGrant
	for cur := id; len(chain) < maxChain; {
		sg, ok := byID[cur]
		if !ok {
			return nil, deny(CodeUntrustedAgent, "no grant for %q", cur)
		}
		chain = append(chain, sg)
		g := sg.Grant

		if cur == identity.RootID {
			if s.rootPub == nil || g.ParentID != "" || g.PublicKey != base64.StdEncoding.EncodeToString(s.rootPub) ||
				sg.IssuerKey != g.PublicKey || !grantSigned(sg) {
				return nil, deny(CodeUntrustedAgent, "root grant is not the one this daemon holds the key for")
			}
			return chain, nil
		}
		parent, ok := byID[g.ParentID]
		switch {
		case !ok:
			return nil, deny(CodeUntrustedAgent, "parent %q of %q has no grant", g.ParentID, cur)
		case sg.IssuerKey != parent.Grant.PublicKey || !grantSigned(sg):
			return nil, deny(CodeUntrustedAgent, "grant of %q was not signed by %q", cur, g.ParentID)
		case !identity.CapsCover(parent.Grant.Caps, g.Caps):
			return nil, deny(CodeUntrustedAgent, "grant of %q exceeds what %q holds", cur, g.ParentID)
		}
		cur = g.ParentID
	}
	return nil, deny(CodeUntrustedAgent, "delegation chain of %q is cyclic or too deep", id)
}

func grantSigned(sg identity.SignedGrant) bool {
	pub, err := identity.DecodeKey(sg.IssuerKey)
	if err != nil {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(sg.Signature)
	return err == nil && ed25519.Verify(pub, sg.Grant.CanonicalBytes(), sig)
}

// checkRevoked refuses a chain in which any agent was revoked before seq by an
// agent above it. a revocation by anyone else, or with a bad signature, is
// noise an attacker could have written and is ignored
func (s *Server) checkRevoked(chain []identity.SignedGrant, seq uint64) error {
	public, err := s.ws.IDs.Revocations()
	if err != nil {
		return err
	}
	private, err := s.mirror.Revocations()
	if err != nil {
		return err
	}
	for _, sr := range append(public, private...) {
		r := sr.Revocation
		if seq <= r.EffectiveSeq {
			continue
		}
		for i, sg := range chain {
			if sg.Grant.AgentID != r.AgentID {
				continue
			}
			for _, above := range chain[i+1:] {
				if above.Grant.AgentID != r.RevokedBy {
					continue
				}
				if pub, err := identity.DecodeKey(above.Grant.PublicKey); err == nil && sr.VerifySignature(pub) {
					return deny(CodeAgentRevoked, "%q was revoked by %q", r.AgentID, r.RevokedBy)
				}
			}
		}
	}
	return nil
}

// ledgerState is what the daemon knows the ledger to be. it is authoritative:
// the file may grow, but may not contradict it
type ledgerState struct {
	loaded bool
	stamp  fileStamp
	head   string // hash of the last entry
	tree   frontier
}

// fileStamp notices when a file has changed since the daemon last read or wrote
// it. an edit that forges both fields goes unnoticed until the next checkpoint,
// but gains nothing: entries are still chained to the state in memory
type fileStamp struct {
	size    int64
	modTime time.Time
}

func stampFile(p string) (fileStamp, error) {
	info, err := os.Stat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return fileStamp{}, nil
	}
	if err != nil {
		return fileStamp{}, err
	}
	return fileStamp{size: info.Size(), modTime: info.ModTime()}, nil
}

func tampered(format string, args ...any) *APIError {
	return refuse(http.StatusConflict, CodeLedgerTampered, "ledger was tampered with: "+format, args...)
}

// syncLedger reads the ledger if it changed, and refuses one that does not
// extend what was there before
//
// sequence numbers decide whether a revocation applies, so they have to be
// checked rather than believed. otherwise a revoked agent could append a forged
// entry with a low number, or cut the tail off, and be let back in. whether
// each entry is genuine is left to the verifier
func (s *Server) syncLedger() error {
	stamp, err := stampFile(s.ws.Log.Path)
	if err != nil {
		return err
	}
	if s.state.loaded && stamp == s.state.stamp {
		return nil
	}
	entries, err := s.ws.Log.All()
	if err != nil {
		return tampered("%v", err)
	}
	if n := uint64(len(entries)); n < s.state.tree.size {
		return tampered("%d entries where there were %d", n, s.state.tree.size)
	}

	next := ledgerState{stamp: stamp, head: envelope.GenesisHash}
	for _, e := range entries {
		seq := next.tree.size + 1
		if e.Action.Seq != seq || e.Action.PrevHash != next.head {
			return tampered("chain breaks at entry %d", seq)
		}
		next.head = e.Hash()
		next.tree.add(merkle.EnvelopeLeaf(e))
		// the chain makes this one hash stand for every entry before it
		if seq == s.state.tree.size && next.head != s.state.head {
			return tampered("entries up to %d were rewritten", seq)
		}
	}
	if !s.state.loaded && s.rootPub != nil {
		if err := s.checkAgainstRecords(entries); err != nil {
			return err
		}
	}
	// without the root key there was nothing to compare with, so ask again
	next.loaded = s.rootPub != nil
	s.state = next
	return nil
}

// checkAgainstRecords compares a ledger the daemon has not seen before with the
// last checkpoint, the witness and its own revocations, to catch a truncation
// made while no daemon was running. entries cut after the newest of those are
// not missed
func (s *Server) checkAgainstRecords(entries []envelope.Envelope) error {
	// each revocation was made at the head of the ledger. were it shorter now,
	// the revoked agent would be back below the cut
	revs, err := s.mirror.Revocations()
	if err != nil {
		return err
	}
	for _, sr := range revs {
		if seq := sr.Revocation.EffectiveSeq; uint64(len(entries)) < seq {
			return tampered("%d entries, but %q was revoked at %d", len(entries), sr.Revocation.AgentID, seq)
		}
	}

	var known []checkpoint.SignedCheckpoint
	latest, ok, err := s.checkpoints.Latest()
	if err != nil {
		return err
	}
	if ok {
		known = append(known, latest)
	}
	if s.cfg.WitnessPath != "" {
		witness, err := s.checkpoints.ReadWitness(s.cfg.WitnessPath)
		if err == nil {
			known = append(known, witness)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	for _, sc := range known {
		cp := sc.Checkpoint
		if !sc.VerifySignature(s.rootPub) {
			return tampered("checkpoint of epoch %d was not signed by this root", cp.Epoch)
		}
		if uint64(len(entries)) < cp.TreeSize || merkle.RootFromEnvelopes(entries[:cp.TreeSize]) != cp.RootHash {
			return tampered("it does not extend the checkpoint of epoch %d", cp.Epoch)
		}
	}
	return nil
}

// appendEntry writes a signed entry and returns its inclusion proof. the caller
// holds mu and has just synced
func (s *Server) appendEntry(env envelope.Envelope) (merkle.InclusionProof, error) {
	line, err := json.Marshal(env)
	if err != nil {
		return merkle.InclusionProof{}, err
	}
	if err := s.ws.Log.Append(env); err != nil {
		return merkle.InclusionProof{}, err
	}
	proof := s.state.tree.add(merkle.EnvelopeLeaf(env))
	s.state.head = env.Hash()
	// adopt the new stamp only if the file grew by exactly this entry. otherwise
	// the old one stays, and the next request reads the file again
	stamp, err := stampFile(s.ws.Log.Path)
	if err == nil && stamp.size == s.state.stamp.size+int64(len(line))+1 {
		s.state.stamp = stamp
	}
	return proof, nil
}

// frontier is the right edge of an rfc 6962 tree: the roots of its complete
// subtrees, largest first. that is all it takes to append a leaf, to compute
// the root and to prove the newest leaf, so recording an entry does not cost a
// pass over the whole ledger
type frontier struct {
	size  uint64
	peaks [][]byte
}

// add appends a leaf and returns its inclusion proof in the grown tree. the
// newest leaf has only left siblings, and they are exactly the old peaks
func (f *frontier) add(leaf []byte) merkle.InclusionProof {
	proof := merkle.InclusionProof{
		LeafIndex: int(f.size),
		TreeSize:  int(f.size) + 1,
		Hashes:    make([]string, 0, len(f.peaks)),
	}
	for i := len(f.peaks) - 1; i >= 0; i-- {
		proof.Hashes = append(proof.Hashes, hex.EncodeToString(f.peaks[i]))
	}

	// each trailing one bit of the size is a peak the new subtree completes
	h := merkle.LeafHash(leaf)
	for n := f.size; n&1 == 1; n >>= 1 {
		last := len(f.peaks) - 1
		h = merkle.NodeHash(f.peaks[last], h)
		f.peaks = f.peaks[:last]
	}
	f.peaks = append(f.peaks, h)
	f.size++
	return proof
}

func (f *frontier) root() string {
	if f.size == 0 {
		return merkle.RootHex(nil)
	}
	last := len(f.peaks) - 1
	h := f.peaks[last]
	for i := last - 1; i >= 0; i-- {
		h = merkle.NodeHash(f.peaks[i], h)
	}
	return hex.EncodeToString(h)
}

// within reports whether p is dir or lies beneath it, seeing through symlinks
func within(dir, p string) (bool, error) {
	d, err := resolve(dir)
	if err != nil {
		return false, err
	}
	r, err := resolve(p)
	if err != nil {
		return false, err
	}
	rel, err := filepath.Rel(d, r)
	return err == nil && filepath.IsLocal(rel), nil
}

// resolve is EvalSymlinks for a path whose last components may not exist yet
func resolve(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	rest := ""
	for cur := abs; ; cur = filepath.Dir(cur) {
		real, err := filepath.EvalSymlinks(cur)
		if err == nil {
			return filepath.Join(real, rest), nil
		}
		if !errors.Is(err, fs.ErrNotExist) || cur == filepath.Dir(cur) {
			return "", err
		}
		rest = filepath.Join(filepath.Base(cur), rest)
	}
}
