package signer

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sync"
)

const (
	tokensFile = "tokens.json"
	tokenBytes = 32
)

// TokenStore maps agents to the bearer tokens that speak for them
//
// only the sha-256 of a token is kept, so reading the file does not let anyone
// act as an agent. an unsalted fast hash is enough because a token is 32 random
// bytes, not something a person chose
//
// the file is read once, when the store is opened. one process at a time should
// hold a store for a given directory
type TokenStore struct {
	path   string
	mu     sync.RWMutex
	hashes map[string]string // agent id to hex sha-256 of its token
}

// NewTokenStore opens the token file in keysDir. a missing file is an empty
// store; one that does not parse is an error
func NewTokenStore(keysDir string) (*TokenStore, error) {
	if keysDir == "" {
		return nil, errors.New("signer: empty keys directory")
	}
	ts := &TokenStore{path: filepath.Join(keysDir, tokensFile), hashes: map[string]string{}}
	raw, err := os.ReadFile(ts.path)
	if errors.Is(err, os.ErrNotExist) {
		return ts, nil
	}
	if err != nil {
		return nil, err
	}
	var hashes map[string]string
	if err := json.Unmarshal(raw, &hashes); err != nil {
		return nil, fmt.Errorf("signer: %s: %w", ts.path, err)
	}
	for id, h := range hashes {
		if dec, err := hex.DecodeString(h); err != nil || len(dec) != sha256.Size {
			return nil, fmt.Errorf("signer: %s: bad token hash for %q", ts.path, id)
		}
		ts.hashes[id] = h
	}
	return ts, nil
}

// Mint creates a token for agentID and returns it. this is the only time the
// token exists in the clear. an agent has one token, so minting again replaces
// the old one
func (ts *TokenStore) Mint(agentID string) (string, error) {
	if agentID == "" {
		return "", errors.New("signer: empty agent id")
	}
	raw := make([]byte, tokenBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := hex.EncodeToString(raw)

	ts.mu.Lock()
	defer ts.mu.Unlock()
	// the new token counts only once it is on disk
	next := maps.Clone(ts.hashes)
	next[agentID] = hashToken(token)
	if err := ts.save(next); err != nil {
		return "", err
	}
	ts.hashes = next
	return token, nil
}

// Authenticate returns the agent a token speaks for
//
// every entry is compared, with no early exit, so the time taken does not say
// which entry matched or how close a guess came
func (ts *TokenStore) Authenticate(token string) (string, bool) {
	presented := []byte(hashToken(token))
	ts.mu.RLock()
	defer ts.mu.RUnlock()

	agentID, found := "", false
	for id, h := range ts.hashes {
		if subtle.ConstantTimeCompare(presented, []byte(h)) == 1 {
			agentID, found = id, true
		}
	}
	return agentID, found
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// save replaces the file by rename, so a crash leaves the old tokens or the new
// ones and never half a file
func (ts *TokenStore) save(hashes map[string]string) error {
	raw, err := json.MarshalIndent(hashes, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(ts.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, tokensFile+".tmp-*") // created 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(append(raw, '\n'))
	err = errors.Join(err, tmp.Chmod(0o600), tmp.Sync(), tmp.Close())
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), ts.path)
}
