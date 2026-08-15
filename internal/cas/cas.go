// package cas is a content addressed store for artifacts an agent produced
//
// the ledger records a digest, never the bytes. that keeps the ledger small
// and means the artifact on disk can be checked against what was signed at any
// later point, including after the agent that wrote it is gone
package cas

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
)

// Store holds objects under Root/objects
type Store struct {
	Root string
}

// Digest is the content address of a byte slice
func Digest(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

func (s *Store) path(digest string) (string, error) {
	if len(digest) != 64 {
		return "", fmt.Errorf("cas: bad digest length %d", len(digest))
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return "", fmt.Errorf("cas: digest not hex: %w", err)
	}
	return filepath.Join(s.Root, "objects", digest[:2], digest[2:]), nil
}

// Put stores content and returns its digest. writing the same content twice
// is a no op, which is what makes replay safe
func (s *Store) Put(content []byte) (string, error) {
	d := Digest(content)
	p, err := s.path(d)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return "", err
	}
	if _, err := os.Stat(p); err == nil {
		return d, nil
	}
	if err := os.WriteFile(p, content, 0o400); err != nil {
		return "", err
	}
	return d, nil
}

// Get returns the stored bytes for a digest
func (s *Store) Get(digest string) ([]byte, error) {
	p, err := s.path(digest)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(p)
}

// Has reports whether an object is present
func (s *Store) Has(digest string) bool {
	p, err := s.path(digest)
	if err != nil {
		return false
	}
	_, err = os.Stat(p)
	return err == nil
}
