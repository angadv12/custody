// package identity issues and stores agent identities
//
// every agent holds an ed25519 keypair. an agent's right to act is a Grant
// signed by its parent, so the registry forms a delegation tree rooted at one
// self signed supervisor. capabilities may only shrink going down the tree;
// that rule is enforced by the verifier, not asserted here, so a compromised
// issuer cannot quietly widen a grant
package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/angadv12/custody/internal/canon"
)

// RootID is the agent id of the self signed supervisor
const RootID = "supervisor"

// ErrNotFound is returned when an agent has no grant in the registry
var ErrNotFound = errors.New("identity: no grant for agent")

// Now supplies issue and revocation timestamps. tests and evals replace it so
// the bytes they sign are identical across runs
var Now = func() string { return time.Now().UTC().Format(time.RFC3339Nano) }

// Grant is the claim that ParentID delegated Caps to AgentID. an empty
// ExpiresAt means the grant does not expire
type Grant struct {
	AgentID   string   `json:"agent_id"`
	PublicKey string   `json:"public_key"`
	ParentID  string   `json:"parent_id"`
	Caps      []string `json:"caps"`
	IssuedAt  string   `json:"issued_at"`
	ExpiresAt string   `json:"expires_at,omitempty"`
}

// SignedGrant is a Grant plus the issuing parent's signature over it
type SignedGrant struct {
	Grant     Grant  `json:"grant"`
	IssuerKey string `json:"issuer_key"`
	Signature string `json:"signature"`
}

// CanonicalBytes returns the exact bytes a grant signature covers
//
// a grant with no expiry keeps the v1 layout, so registries signed before
// expiry existed still verify. the version tag differs between the layouts, so
// stripping or adding an expiry after signing always breaks the signature
func (g Grant) CanonicalBytes() []byte {
	version := "custody.grant.v1"
	if g.ExpiresAt != "" {
		version = "custody.grant.v2"
	}
	w := canon.New().
		String(version).
		String(g.AgentID).
		String(g.PublicKey).
		String(g.ParentID).
		StringSet(g.Caps).
		String(g.IssuedAt)
	if g.ExpiresAt != "" {
		w.String(g.ExpiresAt)
	}
	return w.Bytes()
}

// GrantExpired reports whether timestamp falls strictly after the grant's
// expiry. a grant with no expiry never expires, and an empty timestamp cannot
// be judged so it reports false; a caller that needs one must require it. a
// value that does not parse reports true alongside the error, so a caller that
// drops the error still fails closed
func GrantExpired(g Grant, timestamp string) (bool, error) {
	if g.ExpiresAt == "" || timestamp == "" {
		return false, nil
	}
	expires, err := time.Parse(time.RFC3339Nano, g.ExpiresAt)
	if err != nil {
		return true, fmt.Errorf("identity: grant expiry: %w", err)
	}
	at, err := time.Parse(time.RFC3339Nano, timestamp)
	if err != nil {
		return true, fmt.Errorf("identity: timestamp: %w", err)
	}
	return at.After(expires), nil
}

// Store is the on disk identity material for one workspace
type Store struct {
	Root string

	// KeysDir overrides where private keys live; empty means Root/keys. it lets
	// a signing service hold keys somewhere the agents cannot read while the
	// registry stays in the workspace
	KeysDir string
}

// IssueOptions carries the optional terms of a grant
type IssueOptions struct {
	// ExpiresAt is an RFC3339 timestamp; empty means the grant never expires
	ExpiresAt string
}

// RegistryPath is the append only log of issued grants
func (s *Store) RegistryPath() string { return filepath.Join(s.Root, "registry.jsonl") }

func (s *Store) keysDir() string {
	if s.KeysDir != "" {
		return s.KeysDir
	}
	return filepath.Join(s.Root, "keys")
}

func (s *Store) keyPath(agentID string) string {
	return filepath.Join(s.keysDir(), agentID+".key")
}

// checkAgentID rejects ids that cannot name a file inside the keys directory.
// an id is caller supplied, and a separator in it would let one agent's name
// address key material somewhere else
func checkAgentID(agentID string) error {
	if strings.TrimSpace(agentID) == "" {
		return errors.New("identity: empty agent id")
	}
	if strings.ContainsAny(agentID, "/\\\x00") {
		return fmt.Errorf("identity: agent id %q contains a path separator", agentID)
	}
	return nil
}

// Init creates the workspace layout and the self signed root supervisor
func (s *Store) Init(rootCaps []string) (SignedGrant, error) {
	for _, d := range []string{s.Root, s.keysDir()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return SignedGrant{}, err
		}
	}
	if _, err := os.Stat(s.RegistryPath()); err == nil {
		return SignedGrant{}, errors.New("identity: workspace already initialized")
	}
	return s.Issue(RootID, "", rootCaps)
}

// Issue mints a keypair for agentID and records a grant signed by parentID.
// an empty parentID produces a self signed root
func (s *Store) Issue(agentID, parentID string, caps []string) (SignedGrant, error) {
	return s.IssueWithOptions(agentID, parentID, caps, IssueOptions{})
}

// IssueWithOptions is Issue with optional terms. an expiry must parse, but one
// already in the past or outliving the parent's is recorded as asked: judging
// a grant is the verifier's job
func (s *Store) IssueWithOptions(agentID, parentID string, caps []string, opts IssueOptions) (SignedGrant, error) {
	if err := checkAgentID(agentID); err != nil {
		return SignedGrant{}, err
	}
	if opts.ExpiresAt != "" {
		if _, err := time.Parse(time.RFC3339Nano, opts.ExpiresAt); err != nil {
			return SignedGrant{}, fmt.Errorf("identity: grant expiry: %w", err)
		}
	}
	if _, err := os.Stat(s.keyPath(agentID)); err == nil {
		return SignedGrant{}, fmt.Errorf("identity: agent %q already exists", agentID)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return SignedGrant{}, err
	}

	grant := Grant{
		AgentID:   agentID,
		PublicKey: base64.StdEncoding.EncodeToString(pub),
		ParentID:  parentID,
		Caps:      caps,
		IssuedAt:  Now(),
		ExpiresAt: opts.ExpiresAt,
	}

	// the root signs its own grant; every other grant is signed by its parent,
	// which is what makes the chain walkable offline
	signer := priv
	issuerPub := pub
	if parentID != "" {
		parentGrant, err := s.Find(parentID)
		if err != nil {
			return SignedGrant{}, fmt.Errorf("identity: parent %q: %w", parentID, err)
		}
		signer, err = s.LoadPrivate(parentID)
		if err != nil {
			return SignedGrant{}, err
		}
		issuerPub, err = DecodeKey(parentGrant.Grant.PublicKey)
		if err != nil {
			return SignedGrant{}, err
		}
	}

	sg := SignedGrant{
		Grant:     grant,
		IssuerKey: base64.StdEncoding.EncodeToString(issuerPub),
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(signer, grant.CanonicalBytes())),
	}

	if err := s.SavePrivate(agentID, priv); err != nil {
		return SignedGrant{}, err
	}
	if err := s.AppendGrant(sg); err != nil {
		return SignedGrant{}, err
	}
	return sg, nil
}

// LoadPrivate reads an agent's signing key
//
// v0 keeps private keys on disk at 0600. that is adequate for a single trusted
// operator and not adequate for a real deployment, where the agent should never
// hold its key: it calls a local signing service that holds the key and applies
// policy. tracked in docs/DESIGN.md under threat model gaps
func (s *Store) LoadPrivate(agentID string) (ed25519.PrivateKey, error) {
	if err := checkAgentID(agentID); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(s.keyPath(agentID))
	if err != nil {
		return nil, err
	}
	dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, err
	}
	if len(dec) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("identity: bad private key size %d", len(dec))
	}
	return ed25519.PrivateKey(dec), nil
}

// SavePrivate writes an agent's signing key at 0600, creating the keys
// directory if needed. it replaces any key already stored for the agent; Issue
// is what refuses to reuse an id
func (s *Store) SavePrivate(agentID string, priv ed25519.PrivateKey) error {
	if err := checkAgentID(agentID); err != nil {
		return err
	}
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("identity: bad private key size %d", len(priv))
	}
	if err := os.MkdirAll(s.keysDir(), 0o700); err != nil {
		return err
	}
	enc := base64.StdEncoding.EncodeToString(priv)
	return os.WriteFile(s.keyPath(agentID), []byte(enc+"\n"), 0o600)
}

// AppendGrant adds a grant to the registry exactly as given. nothing is
// checked here, for the same reason Issue does not check attenuation
func (s *Store) AppendGrant(sg SignedGrant) error { return appendLine(s.RegistryPath(), sg) }

// All returns every grant in issue order
func (s *Store) All() ([]SignedGrant, error) {
	return readLines[SignedGrant](s.RegistryPath(), "registry")
}

// appendLine adds one json record to an append only log
func appendLine(path string, v any) error {
	line, err := json.Marshal(v)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(line, '\n'))
	return err
}

// readLines parses a json lines log. a missing file is an empty log; name
// labels parse errors
func readLines[T any](path, name string) ([]T, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []T
	for i, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var v T
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			return nil, fmt.Errorf("identity: %s line %d: %w", name, i+1, err)
		}
		out = append(out, v)
	}
	return out, nil
}

// Find returns the grant for one agent
func (s *Store) Find(agentID string) (SignedGrant, error) {
	all, err := s.All()
	if err != nil {
		return SignedGrant{}, err
	}
	for _, sg := range all {
		if sg.Grant.AgentID == agentID {
			return sg, nil
		}
	}
	return SignedGrant{}, ErrNotFound
}

// DecodeKey parses a base64 ed25519 public key
func DecodeKey(s string) (ed25519.PublicKey, error) {
	dec, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(dec) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("identity: bad public key size %d", len(dec))
	}
	return ed25519.PublicKey(dec), nil
}
