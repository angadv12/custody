// package workspace binds the three on disk stores that make up one custody
// workspace, so the cli, the eval runner and the adversary fixtures all open
// it the same way
package workspace

import (
	"path/filepath"

	"github.com/angadv12/custody/internal/cas"
	"github.com/angadv12/custody/internal/identity"
	"github.com/angadv12/custody/internal/ledger"
	"github.com/angadv12/custody/internal/recorder"
)

// Workspace is one recorded environment
type Workspace struct {
	Dir string
	IDs *identity.Store
	Log *ledger.Ledger
	CAS *cas.Store
	Rec *recorder.Recorder
}

// Open returns a workspace rooted at dir. it does not create anything;
// call IDs.Init to establish a new one
func Open(dir string) *Workspace {
	w := &Workspace{
		Dir: dir,
		IDs: &identity.Store{Root: dir},
		Log: &ledger.Ledger{Path: filepath.Join(dir, "ledger.jsonl")},
		CAS: &cas.Store{Root: dir},
	}
	w.Rec = &recorder.Recorder{IDs: w.IDs, Log: w.Log, CAS: w.CAS}
	return w
}
