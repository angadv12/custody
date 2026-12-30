package identity_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/angadv12/custody/internal/canon"
	"github.com/angadv12/custody/internal/identity"
)

const fixedNow = "2026-01-02T03:04:05Z"

func fixClock(t *testing.T) {
	t.Helper()
	prev := identity.Now
	identity.Now = func() string { return fixedNow }
	t.Cleanup(func() { identity.Now = prev })
}

func newStore(t *testing.T) *identity.Store {
	t.Helper()
	fixClock(t)
	s := &identity.Store{Root: filepath.Join(t.TempDir(), ".custody")}
	if _, err := s.Init([]string{"fs.write", "tool.*"}); err != nil {
		t.Fatalf("init: %v", err)
	}
	return s
}

func mustIssue(t *testing.T, s *identity.Store, id, parent string, caps ...string) identity.SignedGrant {
	t.Helper()
	sg, err := s.Issue(id, parent, caps)
	if err != nil {
		t.Fatalf("issue %s: %v", id, err)
	}
	return sg
}

func pubOf(t *testing.T, sg identity.SignedGrant) ed25519.PublicKey {
	t.Helper()
	pub, err := identity.DecodeKey(sg.Grant.PublicKey)
	if err != nil {
		t.Fatalf("decode key: %v", err)
	}
	return pub
}

func grantVerifies(t *testing.T, sg identity.SignedGrant) bool {
	t.Helper()
	pub, err := identity.DecodeKey(sg.IssuerKey)
	if err != nil {
		t.Fatalf("issuer key: %v", err)
	}
	sig, err := base64.StdEncoding.DecodeString(sg.Signature)
	if err != nil {
		t.Fatalf("signature: %v", err)
	}
	return ed25519.Verify(pub, sg.Grant.CanonicalBytes(), sig)
}

// grants

// the digest was computed with the encoder as it stood before expiry existed.
// if it changes, every registry already signed stops verifying
func TestGrantV1BytesAreFrozen(t *testing.T) {
	g := identity.Grant{
		AgentID: "reviewer", PublicKey: "cHVi", ParentID: "supervisor",
		Caps: []string{"tool.Read", "fs.write", "fs.write"}, IssuedAt: fixedNow,
	}
	sum := sha256.Sum256(g.CanonicalBytes())
	const want = "b78e3ae607a07cc2a57e9796f1afafff0bc2d3b2bdbb8691c9531cc2f2a24dc7"
	if got := hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("v1 grant bytes changed: %s", got)
	}

	line, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(line), "expires_at") {
		t.Fatalf("a grant with no expiry should not serialize one: %s", line)
	}
}

func TestGrantV2Layout(t *testing.T) {
	g := identity.Grant{
		AgentID: "a", PublicKey: "k", ParentID: "p", Caps: []string{"y", "x"},
		IssuedAt: fixedNow, ExpiresAt: "2027-01-01T00:00:00Z",
	}
	want := canon.New().String("custody.grant.v2").String("a").String("k").String("p").
		StringSet([]string{"x", "y"}).String(fixedNow).String("2027-01-01T00:00:00Z").Bytes()
	if string(g.CanonicalBytes()) != string(want) {
		t.Fatal("v2 grant layout differs from the documented field order")
	}
}

func TestIssueWithExpiryRoundTrips(t *testing.T) {
	s := newStore(t)
	const expiry = "2027-01-01T00:00:00Z"
	if _, err := s.IssueWithOptions("temp", identity.RootID, []string{"fs.write:src/**"},
		identity.IssueOptions{ExpiresAt: expiry}); err != nil {
		t.Fatal(err)
	}
	sg, err := s.Find("temp")
	if err != nil {
		t.Fatal(err)
	}
	if sg.Grant.ExpiresAt != expiry || sg.Grant.IssuedAt != fixedNow {
		t.Fatalf("unexpected grant %+v", sg.Grant)
	}
	if !grantVerifies(t, sg) {
		t.Fatal("v2 grant does not verify after a round trip through the registry")
	}

	stripped := sg
	stripped.Grant.ExpiresAt = ""
	if grantVerifies(t, stripped) {
		t.Fatal("removing the expiry left the signature valid")
	}
	extended := sg
	extended.Grant.ExpiresAt = "2099-01-01T00:00:00Z"
	if grantVerifies(t, extended) {
		t.Fatal("extending the expiry left the signature valid")
	}

	plain := mustIssue(t, s, "plain", identity.RootID, "fs.write")
	if !grantVerifies(t, plain) {
		t.Fatal("v1 grant does not verify")
	}
	plain.Grant.ExpiresAt = expiry
	if grantVerifies(t, plain) {
		t.Fatal("adding an expiry left the signature valid")
	}
}

func TestIssueRejections(t *testing.T) {
	s := newStore(t)
	mustIssue(t, s, "worker", identity.RootID, "fs.write")

	for _, id := range []string{"", "  ", "../worker", "a/b", `a\b`, "a\x00b", "worker", identity.RootID} {
		if _, err := s.Issue(id, identity.RootID, nil); err == nil {
			t.Errorf("issue accepted agent id %q", id)
		}
	}
	if _, err := s.Issue("orphan", "nobody", nil); !errors.Is(err, identity.ErrNotFound) {
		t.Errorf("missing parent: got %v, want ErrNotFound", err)
	}
	if _, err := s.IssueWithOptions("late", identity.RootID, nil,
		identity.IssueOptions{ExpiresAt: "tomorrow"}); err == nil {
		t.Error("issue accepted an expiry that does not parse")
	}
	if _, err := s.Init(nil); err == nil {
		t.Error("init ran twice on one workspace")
	}

	all, err := s.All()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("rejected issues reached the registry: %d grants", len(all))
	}
}

func TestDefaultClockIsRFC3339(t *testing.T) {
	if _, err := time.Parse(time.RFC3339Nano, identity.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestGrantExpired(t *testing.T) {
	const expiry = "2026-06-01T12:00:00Z"
	tests := []struct {
		name, expires, at string
		want, wantErr     bool
	}{
		{"no expiry", "", "2099-01-01T00:00:00Z", false, false},
		{"no expiry ignores a bad timestamp", "", "junk", false, false},
		{"no timestamp", expiry, "", false, false},
		{"before", expiry, "2026-06-01T11:59:59Z", false, false},
		{"exactly at expiry", expiry, expiry, false, false},
		{"one nanosecond after", expiry, "2026-06-01T12:00:00.000000001Z", true, false},
		// these two order the other way when compared as strings
		{"offset, earlier instant", expiry, "2026-06-01T13:00:00+02:00", false, false},
		{"offset, later instant", expiry, "2026-06-01T11:00:00-02:00", true, false},
		{"fractional expiry", "2026-06-01T12:00:00.5Z", "2026-06-01T12:00:00Z", false, false},
		{"bad expiry", "junk", expiry, true, true},
		{"bad timestamp", expiry, "junk", true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := identity.GrantExpired(identity.Grant{ExpiresAt: tt.expires}, tt.at)
			if got != tt.want || (err != nil) != tt.wantErr {
				t.Fatalf("got %v, %v; want %v, error %v", got, err, tt.want, tt.wantErr)
			}
		})
	}
}

// storage

func TestKeysDirSeparatesKeysFromRegistry(t *testing.T) {
	fixClock(t)
	base := t.TempDir()
	root, keys := filepath.Join(base, "ws"), filepath.Join(base, "private", "keys")
	s := &identity.Store{Root: root, KeysDir: keys}
	if _, err := s.Init([]string{"*"}); err != nil {
		t.Fatal(err)
	}
	mustIssue(t, s, "worker", identity.RootID, "fs.write")

	if _, err := os.Stat(filepath.Join(root, "keys")); !os.IsNotExist(err) {
		t.Fatalf("a keys directory appeared in the workspace: %v", err)
	}
	for _, id := range []string{identity.RootID, "worker"} {
		info, err := os.Stat(filepath.Join(keys, id+".key"))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s key mode is %v", id, info.Mode().Perm())
		}
	}

	// the agents' view of the same workspace: public registry, no keys
	agentView := &identity.Store{Root: root}
	if _, err := agentView.Find("worker"); err != nil {
		t.Fatalf("registry should stay readable: %v", err)
	}
	if _, err := agentView.LoadPrivate("worker"); err == nil {
		t.Fatal("private key is reachable without KeysDir")
	}
}

func TestSaveAndLoadPrivate(t *testing.T) {
	s := &identity.Store{Root: t.TempDir()}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SavePrivate("a", priv); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(s.Root, "keys", "a.key")); err != nil {
		t.Fatalf("default key location moved: %v", err)
	}
	got, err := s.LoadPrivate("a")
	if err != nil {
		t.Fatal(err)
	}
	if !got.Public().(ed25519.PublicKey).Equal(pub) {
		t.Fatal("loaded a different key")
	}

	if err := s.SavePrivate("a", priv[:10]); err == nil {
		t.Error("saved a truncated key")
	}
	if err := s.SavePrivate("../a", priv); err == nil {
		t.Error("saved a key outside the keys directory")
	}
	if _, err := s.LoadPrivate("../keys/a"); err == nil {
		t.Error("loaded a key through a traversing id")
	}
}

func TestAppendGrantRecordsWhatItIsGiven(t *testing.T) {
	s := newStore(t)
	forged := identity.SignedGrant{
		Grant:     identity.Grant{AgentID: "ghost", ParentID: "nobody", Caps: []string{"*"}},
		Signature: "junk",
	}
	if err := s.AppendGrant(forged); err != nil {
		t.Fatal(err)
	}
	got, err := s.Find("ghost")
	if err != nil {
		t.Fatal(err)
	}
	if got.Signature != "junk" || got.Grant.ParentID != "nobody" {
		t.Fatalf("grant altered on the way in: %+v", got)
	}
}

func TestRegistryParseErrorNamesTheLine(t *testing.T) {
	s := newStore(t)
	if err := os.WriteFile(s.RegistryPath(), []byte("{}\nnot json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.All(); err == nil || !strings.Contains(err.Error(), "registry line 2") {
		t.Fatalf("got %v", err)
	}
}

// capabilities

func TestParseCap(t *testing.T) {
	tests := []struct {
		in, base, scope string
		scoped          bool
	}{
		{"*", "*", "", false},
		{"fs.write", "fs.write", "", false},
		{"tool.*", "tool.*", "", false},
		{"fs.write:src/**", "fs.write", "src/**", true},
		{"fs.write:", "fs.write", "", true},
		{"fs.write:C:/x", "fs.write", "C:/x", true},
		{"", "", "", false},
	}
	for _, tt := range tests {
		base, scope, scoped := identity.ParseCap(tt.in)
		if base != tt.base || scope != tt.scope || scoped != tt.scoped {
			t.Errorf("ParseCap(%q) = %q, %q, %v", tt.in, base, scope, scoped)
		}
	}
}

func TestNormalizeTarget(t *testing.T) {
	ok := map[string]string{
		"src/a.go":              "src/a.go",
		"./src/a.go":            "src/a.go",
		"././src//a.go":         "src/a.go",
		"  src/a.go\n":          "src/a.go",
		`src\api\a.go`:          "src/api/a.go",
		"src/":                  "src",
		".":                     ".",
		"./":                    ".",
		"a/..":                  ".",
		"src/../GREENLIGHT.md":  "GREENLIGHT.md",
		"/a/b/../c":             "/a/c",
		"//a":                   "/a",
		"/":                     "/",
		"/a/..":                 "/",
		"..hidden/a":            "..hidden/a",
		".../a":                 ".../a",
		"a..b":                  "a..b",
		".env":                  ".env",
		"src/a b.go":            "src/a b.go",
		"src/%2e%2e/GREENLIGHT": "src/%2e%2e/GREENLIGHT",
	}
	for in, want := range ok {
		got, err := identity.NormalizeTarget(in)
		if err != nil || got != want {
			t.Errorf("NormalizeTarget(%q) = %q, %v; want %q", in, got, err, want)
		}
	}

	for _, in := range []string{
		"", "   ", "..", "../", "../x", "./../x", "a/../../b", "a/b/../../../c",
		`..\x`, `src\..\..\x`, " ../x",
		"/..", "/../etc/passwd", "/a/../../etc/passwd",
		// climbs out and comes back: clean hides it, the raw path still left
		"../ws/src/a.go", "a/../../a/b",
		"src/a\x00.go",
		"./ ../x", "./ x", "x /.",
	} {
		if got, err := identity.NormalizeTarget(in); err == nil {
			t.Errorf("NormalizeTarget(%q) = %q, want an error", in, got)
		}
	}
}

func TestScopeMatches(t *testing.T) {
	tests := []struct {
		pattern, target string
		want            bool
	}{
		{"src/**", "src/a.go", true},
		{"src/**", "src/a/b/c.go", true},
		{"src/**", "src", true},
		{"src/**", "./src/a.go", true},
		{"src/**", `src\a.go`, true},
		{"src/**", "docs/../src/a.go", true},
		{"src/**", "src2/a.go", false},
		{"src/**", "SRC/a.go", false},
		{"src/**", "lib/src/a.go", false},
		{"src/**", "GREENLIGHT.md", false},
		{"src/**", "src/../GREENLIGHT.md", false},
		{"src/**", "src/x/../../GREENLIGHT.md", false},
		{"src/**", `src\..\GREENLIGHT.md`, false},
		{"src/**", "src/../../src/a.go", false},
		{"src/**", "", false},
		{"src/**", ".", false},

		{"src/*", "src/a.go", true},
		{"src/*", "src/.env", true},
		{"src/*", "src/a/b.go", false},
		{"src/*", "src", false},

		{"docs/*.md", "docs/a.md", true},
		{"docs/*.md", "docs/.md", true},
		{"docs/*.md", "docs/sub/a.md", false},
		{"docs/*.md", "docs/a.txt", false},
		{"docs/*.md", "docs/a.md.txt", false},

		{"README.md", "README.md", true},
		{"README.md", "README.md/x", false},
		{"README.md", "READMEXmd", false},
		{"README.md", "docs/README.md", false},

		{"**", "a", true},
		{"**", "a/b/c", true},
		{"**", ".", true},
		{"**", "/etc/passwd", true},
		{"**", "../x", false},
		{"**/**", "/etc/passwd", true},
		{"*", "a", true},
		{"*", "a/b", false},
		{"*", ".", false},
		{"*", "/a", false},

		{"**/*.go", "a.go", true},
		{"**/*.go", "a/b/c.go", true},
		{"**/*.go", "/a/b.go", false},
		{"src/**/test/*.go", "src/test/a.go", true},
		{"src/**/test/*.go", "src/a/b/test/a.go", true},
		{"src/**/test/*.go", "src/a/b/a.go", false},
		{"a/**/b/**/c", "a/x/b/b/y/c", true},
		{"a/**/b/**/c", "a/x/y/c", false},

		{"a*b*c", "aXbYbZc", true},
		{"a*b*c", "aXcYb", false},
		{"src/***", "src/a", true},
		{"src/***", "src/a/b", false},
		{"src/**.go", "src/a.go", true},
		{"src/**.go", "src/a/b.go", false},

		// only the star is special
		{"a?.go", "ab.go", false},
		{"[ab].go", "a.go", false},
		{"{a,b}.go", "a.go", false},

		{"/etc/**", "/etc/passwd", true},
		{"/etc/**", "etc/passwd", false},
		{"etc/**", "/etc/passwd", false},
		{"/**", "/etc/passwd", true},
		{"/**", "etc/passwd", false},
		{"/etc/**", "/etc/../root/x", false},

		{"./src/**", "src/a.go", true},
		{"src/", "src/a.go", false},
		{"", "a", false},
		{"..", "a", false},
		{"../**", "a", false},
		{"src/../**", "a", false},
		{"src/**/..", "src/a", false},
		{`src\..\**`, "a", false},
	}
	for _, tt := range tests {
		if got := identity.ScopeMatches(tt.pattern, tt.target); got != tt.want {
			t.Errorf("ScopeMatches(%q, %q) = %v", tt.pattern, tt.target, got)
		}
	}
}

func TestScopeCovers(t *testing.T) {
	tests := []struct {
		parent, child string
		want          bool
	}{
		{"**", "**", true},
		{"**", "src/**", true},
		{"**", "a/*.go", true},
		{"**", "/etc/**", true},
		{"**", ".", true},
		{"**", "../x", false},
		{"**", "a/../b", false},
		{"**", "", false},

		{"src/**", "src/**", true},
		{"src/**", "src/sub/**", true},
		{"src/**", "src/*", true},
		{"src/**", "src/*.go", true},
		{"src/**", "src/sub/file.go", true},
		{"src/**", "src/file.go", true},
		{"src/**", "src/**/*.go", true},
		{"src/**", "src", true},
		{"src/**", "**", false},
		{"src/**", "*", false},
		{"src/**", "*/a.go", false},
		{"src/**", "src2/**", false},
		{"src/**", "src*/a", false},
		{"src/**", "docs/**", false},
		{"src/**", "/src/**", false},
		{"src/**", "src/../docs/**", false},
		{"src/**", "src/../src/a.go", false},
		{"src/**", `src\..\docs`, false},

		{"src/*", "src/*", true},
		{"src/*", "src/*.md", true},
		{"src/*", "src/file.go", true},
		{"src/*", "src/**", false},
		{"src/*", "src/sub/file.go", false},
		{"src/*", "src", false},

		{"src/*.md", "src/*.md", true},
		{"src/*.md", "src/foo.md", true},
		{"src/*.md", "src/foo*.md", true},
		{"src/*.md", "src/*", false},
		{"src/*.md", "src/*.m*", false},
		{"src/*.md", "src/foo.txt", false},
		{"src/*.md", "src/**", false},

		{"a*c", "ab*c", true},
		{"a*b*c", "a*c", false},
		{"a*c", "a*b*c", true},

		{"README.md", "README.md", true},
		{"README.md", "./README.md", true},
		{"README.md", "*", false},

		{"**/*.go", "src/**/*.go", true},
		{"**/*.go", "*.go", true},
		{"**/*.go", "**", false},
		{"src/**/**", "src/**", true},
		{"src/**", "src/**/**", true},

		{"/**", "/etc/*", true},
		{"/**", "**", false},
		{"/**", "etc/*", false},
		{"../**", "../a", false},
		{"..", "..", false},
	}
	for _, tt := range tests {
		if got := identity.ScopeCovers(tt.parent, tt.child); got != tt.want {
			t.Errorf("ScopeCovers(%q, %q) = %v", tt.parent, tt.child, got)
		}
	}
}

// the hand written matrix only holds the cases someone thought of. this checks
// the actual claim, that covering implies matching everything the child
// matches, over every pattern and path a small alphabet can build
func TestScopeCoversIsSound(t *testing.T) {
	patterns := paths([]string{"a", "b", "*", "**", "a*", "*b", "a*b"}, 3)
	targets := paths([]string{"a", "b", "ab", "aab", "ba", "c"}, 4)

	matched := make([][]bool, len(patterns))
	// every pattern, path and pair is checked; the shards only spread the work
	// across cores
	shards := runtime.GOMAXPROCS(0)
	var wg sync.WaitGroup
	for shard := range shards {
		wg.Go(func() {
			for i := shard; i < len(patterns); i += shards {
				row := make([]bool, len(targets))
				for j, tg := range targets {
					row[j] = identity.ScopeMatches(patterns[i], tg)
				}
				matched[i] = row
			}
		})
	}
	wg.Wait()

	var covered atomic.Int64
	t.Run("pairs", func(t *testing.T) {
		for shard := range shards {
			t.Run(fmt.Sprint(shard), func(t *testing.T) {
				t.Parallel()
				for i := shard; i < len(patterns); i += shards {
					covered.Add(checkCoverRow(t, patterns, targets, matched, i))
				}
			})
		}
	})
	if n := covered.Load(); n <= int64(len(patterns)) {
		t.Fatalf("only %d covered pairs, the property was barely exercised", n)
	}
}

// checkCoverRow tests one parent against every child and returns how many it
// covers
func checkCoverRow(t *testing.T, patterns, targets []string, matched [][]bool, i int) int64 {
	t.Helper()
	parent, covered := patterns[i], int64(0)
	for j, child := range patterns {
		if !identity.ScopeCovers(parent, child) {
			if parent == child {
				t.Errorf("%q does not cover itself", parent)
			}
			// with no wildcard in the child there is nothing to be
			// conservative about, so the answer must be exact
			if !strings.Contains(child, "*") && identity.ScopeMatches(parent, child) {
				t.Errorf("%q matches %q but does not cover it", parent, child)
			}
			continue
		}
		covered++
		for k, tg := range targets {
			if matched[j][k] && !matched[i][k] {
				t.Fatalf("%q claims to cover %q but misses %q", parent, child, tg)
			}
		}
	}
	return covered
}

// paths builds every relative and absolute path of up to n segments
func paths(segs []string, n int) []string {
	out := []string{".", "/"}
	level := []string{""}
	for range n {
		var next []string
		for _, prefix := range level {
			for _, s := range segs {
				p := strings.TrimPrefix(prefix+"/"+s, "/")
				next = append(next, p)
				out = append(out, p, "/"+p)
			}
		}
		level = next
	}
	return out
}

// a registry is attacker writable, so a hostile pattern must not stall the
// verifier. with backtracking this would not finish
func TestScopeMatchingIsNotExponential(t *testing.T) {
	pattern := strings.Repeat("**/a/", 60) + "b"
	target := strings.TrimSuffix(strings.Repeat("a/", 400), "/")
	done := make(chan bool, 1)
	go func() {
		done <- identity.ScopeMatches(pattern, target) || identity.ScopeCovers(pattern, target+"/**")
	}()
	select {
	case got := <-done:
		if got {
			t.Fatal("pattern should not match")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("matching did not finish")
	}
}

func TestCapsCover(t *testing.T) {
	tests := []struct {
		parent, child string
		want          bool
	}{
		{"*", "*", true},
		{"*", "fs.write", true},
		{"*", "fs.write:src/**", true},
		{"*", "fs.write:../x", false},
		{"*", "fs.write:src/../x", false},
		{"*", "fs.write:", false},

		{"fs.write", "fs.write", true},
		{"fs.write", "fs.write:src/**", true},
		{"fs.write", "fs.write:../x", false},
		{"fs.write", "fs.read:src/**", false},
		{"fs.write", "*", false},
		{"fs.write", "fs.*", false},

		{"fs.write:src/**", "fs.write:src/**", true},
		{"fs.write:src/**", "fs.write:src/api/**", true},
		{"fs.write:src/**", "fs.write:src/a.go", true},
		{"fs.write:src/**", "fs.write", false},
		{"fs.write:**", "fs.write", false},
		{"fs.write:src/**", "fs.write:docs/**", false},
		{"fs.write:src/**", "fs.read:src/a.go", false},
		{"fs.write:src/**", "*", false},
		{"fs.write:../x", "fs.write:../x", false},

		{"tool.*", "tool.Bash", true},
		{"tool.*", "tool.Read", true},
		{"tool.*", "tool.*", true},
		{"tool.*", "tool.mcp.*", true},
		{"tool.*", "tool.Read:src/**", true},
		{"tool.*", "tool", false},
		{"tool.*", "toolbox.x", false},
		{"tool.*", "*", false},
		{"tool.Bash", "tool.*", false},
		{"tool.*:src/**", "tool.Read:src/a", true},
		{"tool.*:src/**", "tool.Read", false},
	}
	for _, tt := range tests {
		if got := identity.CapsCover([]string{tt.parent}, []string{tt.child}); got != tt.want {
			t.Errorf("CapsCover(%q, %q) = %v", tt.parent, tt.child, got)
		}
	}

	if !identity.CapsCover(nil, nil) {
		t.Error("an empty set should be covered by anything")
	}
	if identity.CapsCover(nil, []string{"fs.write"}) {
		t.Error("an empty set should cover nothing")
	}
	parent := []string{"fs.write:src/**", "tool.Bash"}
	if !identity.CapsCover(parent, []string{"tool.Bash", "fs.write:src/a"}) {
		t.Error("each child capability should be free to match a different parent capability")
	}
	if identity.CapsCover(parent, []string{"tool.Bash", "fs.write:docs/a"}) {
		t.Error("one uncovered capability should fail the whole set")
	}
}

func TestCapAllowed(t *testing.T) {
	tests := []struct {
		have, want string
		allowed    bool
	}{
		{"fs.write", "fs.write", true},
		{"*", "fs.write", true},
		{"tool.*", "tool.Bash", true},
		{"tool.Bash", "tool.Read", false},
		{"fs.write:src/**", "fs.write", false},
		{"fs.write:**", "fs.write", false},

		{"fs.write:src/**", "fs.write:src/main.go", true},
		{"fs.write:src/**", "fs.write:docs/a.md", false},
		{"fs.write:src/**", "fs.write:src/../GREENLIGHT.md", false},
		{"fs.write", "fs.write:src/main.go", true},
		{"*", "fs.write:src/main.go", true},
		{"*", "fs.write:../main.go", false},
		{"*", "fs.write:", false},

		// a pattern passed as a target must not slip through as a literal name
		{"fs.write:src/*", "fs.write:src/**", false},
		{"fs.write:src/**", "fs.write:src/*", true},
	}
	for _, tt := range tests {
		if got := identity.CapAllowed([]string{tt.have}, tt.want); got != tt.allowed {
			t.Errorf("CapAllowed(%q, %q) = %v", tt.have, tt.want, got)
		}
	}
	if identity.CapAllowed(nil, "fs.write") {
		t.Error("an empty set allowed something")
	}
}

func TestCapAllowedTarget(t *testing.T) {
	tests := []struct {
		have, base, target string
		want               bool
	}{
		{"fs.write", "fs.write", "", true},
		{"fs.write:src/**", "fs.write", "", false},
		{"fs.write", "fs.write", "any/where", true},
		{"*", "fs.write", "any/where", true},
		{"*", "fs.write", "../out", false},
		{"fs.write", "fs.write", "/../out", false},
		{"fs.write", "fs.write", "  ", false},
		{"fs.write:src/**", "fs.write", "src/a.go", true},
		{"fs.write:src/**", "fs.write", "./src/a.go", true},
		{"fs.write:src/**", "fs.write", "/ws/src/a.go", false},
		{"fs.write:src/**", "fs.write", "src/../GREENLIGHT.md", false},
		{"fs.write:src/**", "fs.write", `src\..\GREENLIGHT.md`, false},
		{"fs.write:src/**", "fs.read", "src/a.go", false},
		{"fs.write:", "fs.write", "src/a.go", false},
		{"tool.*", "tool.Read", "src/a.go", true},
		{"tool.Read:src/**", "tool.Read", "src/a.go", true},
	}
	for _, tt := range tests {
		if got := identity.CapAllowedTarget([]string{tt.have}, tt.base, tt.target); got != tt.want {
			t.Errorf("CapAllowedTarget(%q, %q, %q) = %v", tt.have, tt.base, tt.target, got)
		}
	}
	if !identity.CapAllowedTarget([]string{"fs.write:docs/**", "fs.write:src/**"}, "fs.write", "src/a") {
		t.Error("only the first matching base was considered")
	}
}

func FuzzNormalizeTarget(f *testing.F) {
	for _, s := range []string{"src/a.go", "../x", "/a/../b", `a\..\..\b`, "./ x", "a/ ../.. /b", "", "\x00"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		out, err := identity.NormalizeTarget(in)
		if err != nil {
			if identity.ScopeMatches("**", in) {
				t.Fatalf("%q is invalid but matched", in)
			}
			return
		}
		if slices.Contains(strings.Split(out, "/"), "..") {
			t.Fatalf("%q normalized to %q, which still traverses", in, out)
		}
		again, err := identity.NormalizeTarget(out)
		if err != nil || again != out {
			t.Fatalf("not idempotent: %q then %q, %v", out, again, err)
		}
	})
}

// revocations

func TestRevocationLayout(t *testing.T) {
	r := identity.Revocation{AgentID: "a", RevokedBy: "b", EffectiveSeq: 7, Reason: "why", RevokedAt: fixedNow}
	want := canon.New().String("custody.revocation.v1").String("a").String("b").
		Uint64(7).String("why").String(fixedNow).Bytes()
	if string(r.CanonicalBytes()) != string(want) {
		t.Fatal("revocation layout differs from the documented field order")
	}
}

func TestRevokeRoundTrips(t *testing.T) {
	s := newStore(t)
	worker := mustIssue(t, s, "worker", identity.RootID, "fs.write")
	root, err := s.Find(identity.RootID)
	if err != nil {
		t.Fatal(err)
	}

	if got, err := s.Revocations(); err != nil || len(got) != 0 {
		t.Fatalf("no log yet: got %v, %v", got, err)
	}
	if _, err := s.Revoke("worker", identity.RootID, 3, "key leaked"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Revoke("worker", identity.RootID, 1, "earlier than thought"); err != nil {
		t.Fatal(err)
	}

	all, err := s.Revocations()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("got %d revocations", len(all))
	}
	sr := all[0]
	want := identity.Revocation{AgentID: "worker", RevokedBy: identity.RootID, EffectiveSeq: 3,
		Reason: "key leaked", RevokedAt: fixedNow}
	if sr.Revocation != want || sr.IssuerKey != root.Grant.PublicKey {
		t.Fatalf("unexpected revocation %+v", sr)
	}

	rootPub := pubOf(t, root)
	if !sr.VerifySignature(rootPub) {
		t.Fatal("signature does not verify under the revoker's key")
	}
	if sr.VerifySignature(pubOf(t, worker)) {
		t.Fatal("signature verifies under another agent's key")
	}
	if sr.VerifySignature(nil) {
		t.Fatal("signature verifies under no key")
	}

	edits := map[string]func(*identity.SignedRevocation){
		"agent":     func(r *identity.SignedRevocation) { r.Revocation.AgentID = "other" },
		"revoker":   func(r *identity.SignedRevocation) { r.Revocation.RevokedBy = "other" },
		"seq":       func(r *identity.SignedRevocation) { r.Revocation.EffectiveSeq++ },
		"reason":    func(r *identity.SignedRevocation) { r.Revocation.Reason = "" },
		"time":      func(r *identity.SignedRevocation) { r.Revocation.RevokedAt = "" },
		"signature": func(r *identity.SignedRevocation) { r.Signature = "%" },
	}
	for name, edit := range edits {
		bad := sr
		edit(&bad)
		if bad.VerifySignature(rootPub) {
			t.Errorf("edited %s still verifies", name)
		}
	}
}

func TestRevokeDoesNotJudgeAuthority(t *testing.T) {
	s := newStore(t)
	a := mustIssue(t, s, "a", identity.RootID, "fs.write")
	b := mustIssue(t, s, "b", identity.RootID, "fs.write")

	sr, err := s.Revoke("b", "a", 0, "sibling attack")
	if err != nil {
		t.Fatalf("a sibling must be able to write this so the verifier can catch it: %v", err)
	}
	if !sr.VerifySignature(pubOf(t, a)) {
		t.Fatal("an unauthorized revocation should still be validly signed")
	}
	byID := map[string]identity.SignedGrant{"a": a, "b": b}
	if identity.IsAncestor("a", "b", byID) {
		t.Fatal("a sibling counted as an ancestor")
	}

	if _, err := s.Revoke("a", "nobody", 0, ""); !errors.Is(err, identity.ErrNotFound) {
		t.Errorf("unknown revoker: got %v", err)
	}
	if _, err := s.Revoke("", identity.RootID, 0, ""); err == nil {
		t.Error("revoked an empty agent id")
	}
	if all, _ := s.Revocations(); len(all) != 1 {
		t.Errorf("failed revocations reached the log: %d", len(all))
	}
}

func TestIsAncestor(t *testing.T) {
	tree := func(parents map[string]string) map[string]identity.SignedGrant {
		m := make(map[string]identity.SignedGrant, len(parents))
		for id, p := range parents {
			m[id] = identity.SignedGrant{Grant: identity.Grant{AgentID: id, ParentID: p}}
		}
		return m
	}
	byID := tree(map[string]string{
		identity.RootID: "", "lead": identity.RootID, "dev": "lead", "helper": "dev",
		"peer": identity.RootID, "orphan": "gone", "x": "y", "y": "x", "under": "x",
	})
	tests := []struct {
		ancestor, descendant string
		want                 bool
	}{
		{identity.RootID, "lead", true},
		{identity.RootID, "helper", true},
		{identity.RootID, "unregistered", true},
		{identity.RootID, identity.RootID, false},
		{"lead", "dev", true},
		{"lead", "helper", true},
		{"dev", "lead", false},
		{"lead", "lead", false},
		{"peer", "dev", false},
		{"lead", identity.RootID, false},
		{"lead", "unregistered", false},
		{"lead", "orphan", false},
		{"", "lead", false},
		{"x", "under", true},
		{"lead", "under", false},
		{"x", "x", false},
	}
	for _, tt := range tests {
		if got := identity.IsAncestor(tt.ancestor, tt.descendant, byID); got != tt.want {
			t.Errorf("IsAncestor(%q, %q) = %v", tt.ancestor, tt.descendant, got)
		}
	}

	// a root grant rewritten to name a parent must not put anyone above it
	hijacked := tree(map[string]string{identity.RootID: "evil", "evil": "", "lead": identity.RootID})
	if identity.IsAncestor("evil", "lead", hijacked) || identity.IsAncestor("evil", identity.RootID, hijacked) {
		t.Error("an agent placed itself above the root")
	}

	// a0 <- a1 <- ... with no cycle, longer than the walk allows
	chain := map[string]string{"a0": identity.RootID}
	for i := 1; i <= 70; i++ {
		chain[fmt.Sprintf("a%d", i)] = fmt.Sprintf("a%d", i-1)
	}
	deep := tree(chain)
	if !identity.IsAncestor("a0", "a64", deep) {
		t.Error("an ancestor 64 hops up should be found")
	}
	if identity.IsAncestor("a0", "a65", deep) {
		t.Error("the walk went past its depth limit")
	}
}
