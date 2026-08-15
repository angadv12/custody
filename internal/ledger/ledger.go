// package ledger is the append only action log
//
// one json envelope per line. appends are O_APPEND so concurrent writers do
// not interleave partial lines on a local filesystem. the ordering guarantee
// that actually matters is not the file order but the PrevHash chain, which
// the verifier walks independently
package ledger

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/angadv12/custody/internal/envelope"
)

// Ledger is one append only log file
type Ledger struct {
	Path string
}

// Append writes one envelope
func (l *Ledger) Append(e envelope.Envelope) error {
	if err := os.MkdirAll(filepath.Dir(l.Path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(l.Path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	_, err = f.Write(append(line, '\n'))
	return err
}

// All returns every envelope in file order
func (l *Ledger) All() ([]envelope.Envelope, error) {
	raw, err := os.ReadFile(l.Path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, nil
	}
	var out []envelope.Envelope
	for i, line := range strings.Split(trimmed, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var e envelope.Envelope
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return nil, fmt.Errorf("ledger: line %d: %w", i+1, err)
		}
		out = append(out, e)
	}
	return out, nil
}

// Head returns the hash and sequence number of the last entry. an empty
// ledger reports the genesis hash and sequence zero
func (l *Ledger) Head() (string, uint64, error) {
	all, err := l.All()
	if err != nil {
		return "", 0, err
	}
	if len(all) == 0 {
		return envelope.GenesisHash, 0, nil
	}
	last := all[len(all)-1]
	return last.Hash(), last.Action.Seq, nil
}
