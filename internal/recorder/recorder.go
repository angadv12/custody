// package recorder is the single write path into a workspace
//
// everything that appends to the ledger goes through Append, so there is one
// place where content is stored, the chain head is read and the action is
// signed. a second write path would be a second chance to get the chain wrong
package recorder

import (
	"fmt"
	"sync"
	"time"

	"github.com/angadv12/custody/internal/cas"
	"github.com/angadv12/custody/internal/envelope"
	"github.com/angadv12/custody/internal/identity"
	"github.com/angadv12/custody/internal/ledger"
)

// Recorder binds the three stores of one workspace. it is safe for concurrent
// use, but only through one shared Recorder: the lock does not reach another
// Recorder or another process on the same ledger, where two writers can still
// read the same head and fork the chain
type Recorder struct {
	IDs *identity.Store
	Log *ledger.Ledger
	CAS *cas.Store

	mu sync.Mutex // held for all of Append
}

// Now is the clock, swappable so tests and replays are deterministic
var Now = func() string { return time.Now().UTC().Format(time.RFC3339Nano) }

// Append stores any content, links to the current chain head and signs the
// action with the acting agent's key
func (r *Recorder) Append(agentID, kind, tool, target string, body []byte) (envelope.Envelope, error) {
	// reading the head, signing over it and appending must be one step, or two
	// callers sign the same sequence number
	r.mu.Lock()
	defer r.mu.Unlock()

	priv, err := r.IDs.LoadPrivate(agentID)
	if err != nil {
		return envelope.Envelope{}, fmt.Errorf("no signing key for %q: %w", agentID, err)
	}

	digest := ""
	if body != nil {
		digest, err = r.CAS.Put(body)
		if err != nil {
			return envelope.Envelope{}, err
		}
	}

	prevHash, prevSeq, err := r.Log.Head()
	if err != nil {
		return envelope.Envelope{}, err
	}

	env := envelope.Sign(envelope.Action{
		Seq:       prevSeq + 1,
		AgentID:   agentID,
		Kind:      kind,
		Tool:      tool,
		Target:    target,
		Digest:    digest,
		PrevHash:  prevHash,
		Timestamp: Now(),
	}, priv)

	return env, r.Log.Append(env)
}
