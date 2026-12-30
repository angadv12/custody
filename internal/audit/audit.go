// package audit asks of every file in a workspace what attest asks of one
//
// verify checks the ledger and cannot see a file nobody recorded. audit starts
// from the disk instead, so an action that bypassed the hook, or a tool that
// wrote through some path no policy parsed, still shows up as a file with no
// signature behind it
package audit

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/angadv12/custody/internal/cas"
	"github.com/angadv12/custody/internal/envelope"
)

// file statuses are stable identifiers, like the verifier's rule names
const (
	StatusAttested = "ATTESTED"
	StatusModified = "MODIFIED"
	StatusOrphan   = "ORPHAN"
)

// IgnoreFile lists extra ignore globs, one per line
const IgnoreFile = ".custodyignore"

// FileResult is the verdict for one file. Path is slash separated and relative
// to the workspace. Agent, Seq and LedgerDigest name the signed write the
// verdict was reached against and are empty for an orphan
type FileResult struct {
	Path         string `json:"path"`
	Status       string `json:"status"`
	DiskDigest   string `json:"disk_digest,omitempty"`
	LedgerDigest string `json:"ledger_digest,omitempty"`
	Agent        string `json:"agent,omitempty"`
	Seq          uint64 `json:"seq,omitempty"`
}

// Report is the verdict for one workspace
type Report struct {
	Root       string       `json:"root"`
	TotalFiles int          `json:"total_files"`
	Attested   int          `json:"attested"`
	Modified   int          `json:"modified"`
	Orphans    int          `json:"orphans"`
	Files      []FileResult `json:"files"`
}

// OK reports whether every file has a signed write behind it
func (r Report) OK() bool { return r.Modified == 0 && r.Orphans == 0 }

// BindKeys keeps the entries signed with the key registered for the agent they
// name. keys maps an agent id to its base64 public key, as held in the registry
//
// Run cannot do this itself because it is given names, not keys. without this
// step an attacker who signs as "supervisor" with a self-minted key would have
// their file reported as attested
func BindKeys(entries []envelope.Envelope, keys map[string]string) []envelope.Envelope {
	var out []envelope.Envelope
	for _, e := range entries {
		if key, ok := keys[e.Action.AgentID]; ok && key == e.SignerKey {
			out = append(out, e)
		}
	}
	return out
}

// Run compares every file under workspaceDir with the trusted signed writes
//
// an entry counts only if its agent is in trustedAgents and its signature
// verifies under the key it carries. whether that key belongs to the agent is
// the caller's to establish, with BindKeys or by dropping whatever verify
// flagged. a nil trustedAgents trusts nobody
//
// .git and .custody directories are skipped at any depth, along with anything
// matching ignore or a line of .custodyignore. .custodyignore itself is always
// reported, because a file that can hide others must not be able to hide itself
func Run(workspaceDir string, entries []envelope.Envelope, trustedAgents map[string]bool, ignore []string) (Report, error) {
	rep := Report{Root: workspaceDir, Files: []FileResult{}}

	abs, err := filepath.Abs(workspaceDir)
	if err != nil {
		return Report{}, err
	}
	// WalkDir does not follow a symlinked root, and hosts may report paths in
	// either form
	root, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return Report{}, err
	}
	if info, err := os.Stat(root); err != nil {
		return Report{}, err
	} else if !info.IsDir() {
		return Report{}, fmt.Errorf("audit: %s is not a directory", workspaceDir)
	}

	ig, err := loadIgnore(root, ignore)
	if err != nil {
		return Report{}, err
	}
	idx := buildIndex(entries, trustedAgents, abs, root)

	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			// a file removed mid-walk is no longer part of the workspace
			if p != root && errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if p == root {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)

		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == ".custody" || ig.match(rel, true) {
				return filepath.SkipDir
			}
			return nil
		}
		if rel != IgnoreFile && ig.match(rel, false) {
			return nil
		}
		digest, err := digestFile(p)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		rep.add(idx.judge(rel, digest))
		return nil
	})
	if err != nil {
		return Report{}, err
	}

	// WalkDir orders by path component, which is not the order of the full paths
	sort.Slice(rep.Files, func(i, j int) bool { return rep.Files[i].Path < rep.Files[j].Path })
	return rep, nil
}

func (r *Report) add(f FileResult) {
	r.Files = append(r.Files, f)
	r.TotalFiles++
	switch f.Status {
	case StatusAttested:
		r.Attested++
	case StatusModified:
		r.Modified++
	default:
		r.Orphans++
	}
}

// digestFile hashes what a reader of p would see, so a symlink to a file is
// judged by the content behind it. anything with no readable content, such as
// a fifo, a dangling link or a link to a directory, gets an empty digest: it
// is reported as an orphan rather than silently passed over
func digestFile(p string) (string, error) {
	info, err := os.Stat(p)
	if err != nil {
		if link, lerr := os.Lstat(p); lerr == nil && link.Mode()&fs.ModeSymlink != 0 {
			return "", nil
		}
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", nil
	}
	content, err := os.ReadFile(p)
	if err != nil {
		return "", err
	}
	return cas.Digest(content), nil
}

// index holds the trusted writes by path and by content. later entries win
type index struct {
	byPath   map[string]envelope.Action
	byDigest map[string]envelope.Action
}

func buildIndex(entries []envelope.Envelope, trusted map[string]bool, roots ...string) index {
	idx := index{
		byPath:   make(map[string]envelope.Action),
		byDigest: make(map[string]envelope.Action),
	}
	for _, e := range entries {
		a := e.Action
		if a.Kind != envelope.KindWrite || a.Digest == "" || !trusted[a.AgentID] || !signed(e) {
			continue
		}
		idx.byDigest[a.Digest] = a
		if rel, ok := relTarget(a.Target, roots); ok {
			idx.byPath[rel] = a
		}
	}
	return idx
}

func signed(e envelope.Envelope) bool {
	pub, err := base64.StdEncoding.DecodeString(e.SignerKey)
	return err == nil && len(pub) == ed25519.PublicKeySize && e.VerifySignature(pub)
}

// relTarget maps a recorded target onto a workspace path. hosts record
// absolute paths, the cli records whatever it was given
func relTarget(target string, roots []string) (string, bool) {
	if target == "" {
		return "", false
	}
	if !filepath.IsAbs(target) {
		rel := filepath.Clean(target)
		return filepath.ToSlash(rel), filepath.IsLocal(rel)
	}
	for _, root := range roots {
		if rel, err := filepath.Rel(root, target); err == nil && filepath.IsLocal(rel) {
			return filepath.ToSlash(rel), true
		}
	}
	return "", false
}

func (idx index) judge(rel, digest string) FileResult {
	res := FileResult{Path: rel, Status: StatusOrphan, DiskDigest: digest}

	latest, recorded := idx.byPath[rel]
	match, known := idx.byDigest[digest]
	switch {
	case recorded && latest.Digest == digest:
		res.Status = StatusAttested
		match = latest
	case known:
		res.Status = StatusAttested
	case recorded:
		res.Status = StatusModified
		match = latest
	default:
		return res
	}
	res.LedgerDigest, res.Agent, res.Seq = match.Digest, match.AgentID, match.Seq
	return res
}

// ignoreRule is one glob in the style of a .gitignore line
type ignoreRule struct {
	parts    []string
	anchored bool // the pattern names a path from the root, not a base name
	dirOnly  bool
}

type ignoreSet []ignoreRule

func loadIgnore(root string, extra []string) (ignoreSet, error) {
	lines := append([]string(nil), extra...)
	b, err := os.ReadFile(filepath.Join(root, IgnoreFile))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("audit: %s: %w", IgnoreFile, err)
	}

	var set ignoreSet
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// guessing at a pattern would hide files the author meant to audit
		if strings.HasPrefix(line, "!") {
			return nil, fmt.Errorf("audit: ignore pattern %q: negation is not supported", line)
		}
		if _, err := path.Match(line, ""); err != nil {
			return nil, fmt.Errorf("audit: ignore pattern %q: %w", line, err)
		}
		body := strings.TrimSuffix(line, "/")
		r := ignoreRule{dirOnly: body != line, anchored: strings.Contains(body, "/")}
		if body = path.Clean(strings.TrimPrefix(body, "/")); body == "." {
			return nil, fmt.Errorf("audit: ignore pattern %q would hide the whole workspace", line)
		}
		r.parts = strings.Split(body, "/")
		set = append(set, r)
	}
	return set, nil
}

// match reports whether a path is ignored. the walk never descends into an
// ignored directory, so matching the path itself is enough
func (s ignoreSet) match(rel string, isDir bool) bool {
	for _, r := range s {
		if r.dirOnly && !isDir {
			continue
		}
		if !r.anchored {
			if ok, _ := path.Match(r.parts[0], path.Base(rel)); ok {
				return true
			}
		} else if matchParts(r.parts, strings.Split(rel, "/")) {
			return true
		}
	}
	return false
}

// matchParts matches a path against a glob one component at a time, where **
// stands for any number of components
func matchParts(pat, parts []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			for i := 0; i <= len(parts); i++ {
				if matchParts(pat[1:], parts[i:]) {
					return true
				}
			}
			return false
		}
		if len(parts) == 0 {
			return false
		}
		if ok, _ := path.Match(pat[0], parts[0]); !ok {
			return false
		}
		pat, parts = pat[1:], parts[1:]
	}
	return len(parts) == 0
}
