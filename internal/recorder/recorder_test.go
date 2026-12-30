package recorder_test

import (
	"fmt"
	"sync"
	"testing"

	"github.com/angadv12/custody/internal/envelope"
	"github.com/angadv12/custody/internal/identity"
	"github.com/angadv12/custody/internal/workspace"
)

// without the lock two goroutines read the same head and sign the same
// sequence number, which forks the chain
func TestConcurrentAppendsFormOneChain(t *testing.T) {
	const writers, each = 16, 10

	w := workspace.Open(t.TempDir())
	if _, err := w.IDs.Init([]string{"fs.write"}); err != nil {
		t.Fatal(err)
	}

	start := make(chan struct{})
	returned := make([][]envelope.Envelope, writers)
	var wg sync.WaitGroup
	for g := range writers {
		wg.Go(func() {
			<-start
			for i := range each {
				// the body repeats across goroutines, so storing one object
				// concurrently is exercised too
				env, err := w.Rec.Append(identity.RootID, envelope.KindWrite, "",
					fmt.Sprintf("w%d/%d.md", g, i), fmt.Appendf(nil, "body %d", i))
				if err != nil {
					t.Errorf("writer %d append %d: %v", g, i, err)
					return
				}
				returned[g] = append(returned[g], env)
			}
		})
	}
	close(start)
	wg.Wait()

	entries, err := w.Log.All()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != writers*each {
		t.Fatalf("got %d entries, want %d", len(entries), writers*each)
	}
	prev := envelope.GenesisHash
	for i, e := range entries {
		if e.Action.Seq != uint64(i+1) {
			t.Fatalf("entry %d has seq %d", i+1, e.Action.Seq)
		}
		if e.Action.PrevHash != prev {
			t.Fatalf("entry %d does not link to the one before it", i+1)
		}
		prev = e.Hash()
	}

	// what each caller was handed is what the ledger holds
	for g, envs := range returned {
		for _, e := range envs {
			if entries[e.Action.Seq-1] != e {
				t.Fatalf("writer %d was returned seq %d, which the ledger does not hold", g, e.Action.Seq)
			}
		}
	}
}

func TestFailedAppendReleasesLock(t *testing.T) {
	w := workspace.Open(t.TempDir())
	if _, err := w.IDs.Init([]string{"fs.write"}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Rec.Append("nobody", envelope.KindWrite, "", "a.md", nil); err == nil {
		t.Fatal("appended for an agent with no key")
	}
	if _, err := w.Rec.Append(identity.RootID, envelope.KindWrite, "", "a.md", nil); err != nil {
		t.Fatal(err)
	}
}
