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

// Grant is the claim that ParentID delegated Caps to AgentID
type Grant struct {
	AgentID   string   `json:"agent_id"`
	PublicKey string   `json:"public_key"`
	ParentID  string   `json:"parent_id"`
	Caps      []string `json:"caps"`
	IssuedAt  string   `json:"issued_at"`
}

// SignedGrant is a Grant plus the issuing parent's signature over it
type SignedGrant struct {
	Grant     Grant  `json:"grant"`
	IssuerKey string `json:"issuer_key"`
	Signature string `json:"signature"`
}

// CanonicalBytes returns the exact bytes a grant signature covers
func (g Grant) CanonicalBytes() []byte {
	return canon.New().
		String("custody.grant.v1").
		String(g.AgentID).
		String(g.PublicKey).
		String(g.ParentID).
		StringSet(g.Caps).
		String(g.IssuedAt).
		Bytes()
}

// Store is the on disk identity material for one workspace
type Store struct {
	Root string
}

// RegistryPath is the append only log of issued grants
func (s *Store) RegistryPath() string { return filepath.Join(s.Root, "registry.jsonl") }

func (s *Store) keyPath(agentID string) string {
	return filepath.Join(s.Root, "keys", agentID+".key")
}

// Init creates the workspace layout and the self signed root supervisor
func (s *Store) Init(rootCaps []string) (SignedGrant, error) {
	for _, d := range []string{s.Root, filepath.Join(s.Root, "keys")} {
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
	if strings.TrimSpace(agentID) == "" {
		return SignedGrant{}, errors.New("identity: empty agent id")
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
		IssuedAt:  time.Now().UTC().Format(time.RFC3339Nano),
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

	if err := s.writePrivate(agentID, priv); err != nil {
		return SignedGrant{}, err
	}
	if err := s.appendGrant(sg); err != nil {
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

func (s *Store) writePrivate(agentID string, priv ed25519.PrivateKey) error {
	enc := base64.StdEncoding.EncodeToString(priv)
	return os.WriteFile(s.keyPath(agentID), []byte(enc+"\n"), 0o600)
}

func (s *Store) appendGrant(sg SignedGrant) error {
	f, err := os.OpenFile(s.RegistryPath(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	line, err := json.Marshal(sg)
	if err != nil {
		return err
	}
	_, err = f.Write(append(line, '\n'))
	return err
}

// All returns every grant in issue order
func (s *Store) All() ([]SignedGrant, error) {
	raw, err := os.ReadFile(s.RegistryPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []SignedGrant
	for i, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var sg SignedGrant
		if err := json.Unmarshal([]byte(line), &sg); err != nil {
			return nil, fmt.Errorf("identity: registry line %d: %w", i+1, err)
		}
		out = append(out, sg)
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

// CapsCover reports whether the parent capability set permits every capability
// in child. a trailing ".*" is a prefix wildcard; everything else is exact
func CapsCover(parent, child []string) bool {
	for _, c := range child {
		if !capAllowed(parent, c) {
			return false
		}
	}
	return true
}

// CapAllowed reports whether a capability set permits one capability
func CapAllowed(set []string, want string) bool { return capAllowed(set, want) }

func capAllowed(set []string, want string) bool {
	for _, have := range set {
		if have == want || have == "*" {
			return true
		}
		if strings.HasSuffix(have, ".*") && strings.HasPrefix(want, strings.TrimSuffix(have, "*")) {
			return true
		}
	}
	return false
}
