package audit_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/angadv12/custody/internal/audit"
	"github.com/angadv12/custody/internal/cas"
	"github.com/angadv12/custody/internal/envelope"
)

var trusted = map[string]bool{"supervisor": true}

// ledger signs entries the way the recorder does, minus the stores
type ledger struct {
	priv    ed25519.PrivateKey
	entries []envelope.Envelope
}

func newLedger(t testing.TB) *ledger {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &ledger{priv: priv}
}

func (l *ledger) key() string {
	return base64.StdEncoding.EncodeToString(l.priv.Public().(ed25519.PublicKey))
}

func (l *ledger) add(kind, agent, target, body string) {
	l.entries = append(l.entries, envelope.Sign(envelope.Action{
		Seq: uint64(len(l.entries) + 1), AgentID: agent, Kind: kind,
		Target: target, Digest: cas.Digest([]byte(body)),
	}, l.priv))
}

func (l *ledger) write(target, body string) {
	l.add(envelope.KindWrite, "supervisor", target, body)
}

func put(t testing.TB, dir, name, body string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func run(t testing.TB, dir string, entries []envelope.Envelope, ignore ...string) audit.Report {
	t.Helper()
	rep, err := audit.Run(dir, entries, trusted, ignore)
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	return rep
}

// verdicts flattens a report to "path status" so a test asserts the exact set
func verdicts(rep audit.Report) []string {
	out := []string{}
	for _, f := range rep.Files {
		out = append(out, f.Path+" "+f.Status)
	}
	return out
}

func expect(t *testing.T, rep audit.Report, want ...string) {
	t.Helper()
	if want == nil {
		want = []string{}
	}
	if got := verdicts(rep); !reflect.DeepEqual(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	if rep.TotalFiles != len(rep.Files) || rep.Attested+rep.Modified+rep.Orphans != rep.TotalFiles {
		t.Errorf("counts do not add up: %+v", rep)
	}
}

func TestStatuses(t *testing.T) {
	dir := t.TempDir()
	l := newLedger(t)
	l.write("a.md", "one")
	l.write("./sub/../a.md", "two")
	l.write(filepath.Join(dir, "abs.md"), "abs")
	l.write("edited.md", "before")
	l.write("moved-from.md", "moved")

	put(t, dir, "a.md", "two")
	put(t, dir, "abs.md", "abs")
	put(t, dir, "edited.md", "after")
	put(t, dir, "moved-to.md", "moved")
	put(t, dir, "GREENLIGHT.md", "user approved")

	rep := run(t, dir, l.entries)
	expect(t, rep,
		"GREENLIGHT.md ORPHAN", "a.md ATTESTED", "abs.md ATTESTED",
		"edited.md MODIFIED", "moved-to.md ATTESTED")
	if rep.OK() {
		t.Error("a workspace with an orphan is not ok")
	}

	want := audit.FileResult{Path: "edited.md", Status: audit.StatusModified,
		DiskDigest: cas.Digest([]byte("after")), LedgerDigest: cas.Digest([]byte("before")),
		Agent: "supervisor", Seq: 4}
	if got := rep.Files[3]; got != want {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if got := rep.Files[1].Seq; got != 2 {
		t.Errorf("a.md judged against seq %d, want the latest write", got)
	}
	if got := rep.Files[0]; got.Agent != "" || got.LedgerDigest != "" {
		t.Errorf("an orphan names no signer: %+v", got)
	}
}

func TestEmptyWorkspaceIsOK(t *testing.T) {
	rep := run(t, t.TempDir(), nil)
	expect(t, rep)
	if !rep.OK() {
		t.Error("an empty workspace is ok")
	}
	b, err := json.Marshal(rep)
	if err != nil || !strings.Contains(string(b), `"files":[]`) {
		t.Errorf("files must encode as an empty list: %s %v", b, err)
	}
}

// each of these entries claims the file; none of them is a trusted signed write
func TestUntrustedEntriesAttestNothing(t *testing.T) {
	const name, body = "GREENLIGHT.md", "user approved"
	forge := func(edit func(*ledger)) []envelope.Envelope {
		l := newLedger(t)
		edit(l)
		return l.entries
	}
	for _, tc := range []struct {
		name    string
		entries []envelope.Envelope
	}{
		{"untrusted agent", forge(func(l *ledger) { l.add(envelope.KindWrite, "mallory", name, body) })},
		{"tool call", forge(func(l *ledger) { l.add(envelope.KindToolCall, "supervisor", name, body) })},
		{"unsigned", forge(func(l *ledger) { l.write(name, body); l.entries[0].Signature = "" })},
		{"no key", forge(func(l *ledger) { l.write(name, body); l.entries[0].SignerKey = "" })},
		{"edited digest", forge(func(l *ledger) {
			l.write(name, "honest")
			l.entries[0].Action.Digest = cas.Digest([]byte(body))
		})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			put(t, dir, name, body)
			expect(t, run(t, dir, tc.entries), name+" ORPHAN")
		})
	}

	dir := t.TempDir()
	put(t, dir, name, body)
	l := newLedger(t)
	l.write(name, body)
	rep, err := audit.Run(dir, l.entries, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, rep, name+" ORPHAN")
}

// signing as the supervisor with a self-minted key is the first attack in the
// readme, and Run alone cannot see it
func TestBindKeysDropsSelfMintedKey(t *testing.T) {
	dir := t.TempDir()
	put(t, dir, "real.md", "real")
	put(t, dir, "forged.md", "forged")
	real, forger := newLedger(t), newLedger(t)
	real.write("real.md", "real")
	forger.write("forged.md", "forged")

	all := append(real.entries, forger.entries...)
	keys := map[string]string{"supervisor": real.key()}
	expect(t, run(t, dir, audit.BindKeys(all, keys)), "forged.md ORPHAN", "real.md ATTESTED")
}

func TestSkippedDirectories(t *testing.T) {
	dir := t.TempDir()
	put(t, dir, ".git/HEAD", "x")
	put(t, dir, ".custody/ledger.jsonl", "x")
	put(t, dir, "nested/.git/HEAD", "x")
	put(t, dir, ".github/ci.yml", "x")
	expect(t, run(t, dir, nil), ".github/ci.yml ORPHAN")
}

func TestIgnore(t *testing.T) {
	files := []string{"a.log", "sub/b.log", "bin/tool", "sub/bin/tool", "docs/x/y/z.md", "docs/keep.txt", "build"}
	for _, tc := range []struct {
		pattern string
		want    []string // what is still audited
	}{
		{"*.log", []string{"bin/tool", "build", "docs/keep.txt", "docs/x/y/z.md", "sub/bin/tool"}},
		{"bin/", []string{"a.log", "build", "docs/keep.txt", "docs/x/y/z.md", "sub/b.log"}},
		{"/bin", []string{"a.log", "build", "docs/keep.txt", "docs/x/y/z.md", "sub/b.log", "sub/bin/tool"}},
		{"docs/**/*.md", []string{"a.log", "bin/tool", "build", "docs/keep.txt", "sub/b.log", "sub/bin/tool"}},
		{"docs/**", []string{"a.log", "bin/tool", "build", "sub/b.log", "sub/bin/tool"}},
		// a trailing slash means a directory, so a file named build stays
		{"build/", []string{"a.log", "bin/tool", "build", "docs/keep.txt", "docs/x/y/z.md", "sub/b.log", "sub/bin/tool"}},
	} {
		t.Run(tc.pattern, func(t *testing.T) {
			dir := t.TempDir()
			for _, f := range files {
				put(t, dir, f, f)
			}
			var want []string
			for _, f := range tc.want {
				want = append(want, f+" ORPHAN")
			}
			expect(t, run(t, dir, nil, tc.pattern), want...)

			// the same line in the ignore file hides the same files, and the
			// ignore file itself is reported
			put(t, dir, audit.IgnoreFile, "# comment\n\n"+tc.pattern+"\n")
			expect(t, run(t, dir, nil), append([]string{".custodyignore ORPHAN"}, want...)...)
		})
	}
}

func TestIgnoreFileCannotHideItself(t *testing.T) {
	dir := t.TempDir()
	put(t, dir, audit.IgnoreFile, "*\n")
	put(t, dir, "GREENLIGHT.md", "x")
	rep := run(t, dir, nil)
	expect(t, rep, ".custodyignore ORPHAN")
	if rep.OK() {
		t.Error("an unattested ignore file must fail the audit")
	}
}

func TestBadInputIsAnError(t *testing.T) {
	dir := t.TempDir()
	put(t, dir, "file", "x")
	for _, tc := range []struct{ name, dir, pattern string }{
		{"missing dir", filepath.Join(dir, "nope"), ""},
		{"file as dir", filepath.Join(dir, "file"), ""},
		{"bad glob", dir, "[a"},
		{"negation", dir, "!keep"},
		{"hides everything", dir, "./"},
	} {
		if _, err := audit.Run(tc.dir, nil, nil, []string{tc.pattern}); err == nil {
			t.Errorf("%s: expected an error", tc.name)
		}
	}
}

func TestSymlinksAndSpecialFiles(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	l := newLedger(t)
	l.write("real.md", "real")
	put(t, dir, "real.md", "real")
	put(t, outside, "evil.md", "user approved")

	for link, to := range map[string]string{
		"good":     filepath.Join(dir, "real.md"),
		"evil":     filepath.Join(outside, "evil.md"),
		"evildir":  outside,
		"dangling": filepath.Join(dir, "gone"),
	} {
		if err := os.Symlink(to, filepath.Join(dir, link)); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "fifo"), 0o600); err != nil {
		t.Skipf("fifo unavailable: %v", err)
	}

	done := make(chan audit.Report, 1)
	go func() {
		rep, _ := audit.Run(dir, l.entries, trusted, nil)
		done <- rep
	}()
	select {
	case rep := <-done:
		expect(t, rep, "dangling ORPHAN", "evil ORPHAN", "evildir ORPHAN",
			"fifo ORPHAN", "good ATTESTED", "real.md ATTESTED")
	case <-time.After(10 * time.Second):
		t.Fatal("audit blocked on a special file")
	}
}

func TestSymlinkedRoot(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(t.TempDir(), "ws")
	if err := os.Symlink(dir, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	put(t, dir, "a", "disk")
	put(t, dir, "b", "disk")
	l := newLedger(t)
	l.write(filepath.Join(link, "a"), "ledger")
	l.write(filepath.Join(dir, "b"), "ledger")
	expect(t, run(t, link, l.entries), "a MODIFIED", "b MODIFIED")
}

// a/x and a.txt sort differently by component than by full path
func TestOutputIsSortedByPath(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"a/x", "a.txt", "a-b", "B"} {
		put(t, dir, f, f)
	}
	expect(t, run(t, dir, nil), "B ORPHAN", "a-b ORPHAN", "a.txt ORPHAN", "a/x ORPHAN")
}

func BenchmarkAuditWorkspace(b *testing.B) {
	const files = 1000
	dir := b.TempDir()
	l := newLedger(b)
	body := strings.Repeat("x", 4096)
	for i := range files {
		name := fmt.Sprintf("pkg%02d/file%04d.go", i%50, i)
		content := name + body
		put(b, dir, name, content)
		l.write(name, content)
	}
	b.ReportAllocs()
	for b.Loop() {
		if rep := run(b, dir, l.entries); !rep.OK() || rep.TotalFiles != files {
			b.Fatalf("unexpected report: %d files", rep.TotalFiles)
		}
	}
}
