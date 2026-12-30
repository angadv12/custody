package workspace_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/angadv12/custody/internal/envelope"
	"github.com/angadv12/custody/internal/identity"
	"github.com/angadv12/custody/internal/workspace"
)

func TestOpenWithKeysDirKeepsKeysOutside(t *testing.T) {
	dir, keys := filepath.Join(t.TempDir(), ".custody"), filepath.Join(t.TempDir(), "keys")
	w := workspace.OpenWithKeysDir(dir, keys)
	if _, err := w.IDs.Init([]string{"fs.write"}); err != nil {
		t.Fatal(err)
	}
	// the recorder has to sign with the same relocated keys
	if _, err := w.Rec.Append(identity.RootID, envelope.KindWrite, "", "a.md", []byte("a")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(keys, identity.RootID+".key")); err != nil {
		t.Errorf("key is not in the keys directory: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "keys")); !os.IsNotExist(err) {
		t.Errorf("workspace has a keys directory, err %v", err)
	}
	if _, err := workspace.Open(dir).IDs.LoadPrivate(identity.RootID); err == nil {
		t.Error("the plain workspace can still load the key")
	}
}

func TestOpenBindsCheckpointLog(t *testing.T) {
	dir := t.TempDir()
	w := workspace.Open(dir)
	if want := filepath.Join(dir, "checkpoints.jsonl"); w.Checkpoints.Path != want {
		t.Errorf("got %s, want %s", w.Checkpoints.Path, want)
	}
}
