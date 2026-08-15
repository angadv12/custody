// package evalrun is the golden set harness
//
// each scenario is a sequence of steps plus the exact set of rules the
// verifier is expected to report. grading is set equality, not "contains", so
// a scenario fails both when the verifier misses an attack and when it
// over-reports on a clean workspace. false positives are how a security tool
// gets turned off, so they have to fail the build too
package evalrun

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/angadv12/custody/internal/adversary"
	"github.com/angadv12/custody/internal/envelope"
	"github.com/angadv12/custody/internal/identity"
	"github.com/angadv12/custody/internal/recorder"
	"github.com/angadv12/custody/internal/verify"
	"github.com/angadv12/custody/internal/workspace"
)

// Step is one action in a scenario
type Step struct {
	Op      string   `json:"op"`
	Agent   string   `json:"agent,omitempty"`
	Parent  string   `json:"parent,omitempty"`
	Caps    []string `json:"caps,omitempty"`
	Tool    string   `json:"tool,omitempty"`
	Target  string   `json:"target,omitempty"`
	Content string   `json:"content,omitempty"`
	Index   int      `json:"index,omitempty"`
}

// Scenario is one golden case
type Scenario struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Steps       []Step   `json:"steps"`
	ExpectClean bool     `json:"expect_clean"`
	ExpectRules []string `json:"expect_rules"`
}

// Result is the graded outcome of one scenario
type Result struct {
	Name    string        `json:"name"`
	Pass    bool          `json:"pass"`
	Reasons []string      `json:"reasons,omitempty"`
	Got     []string      `json:"rules_reported"`
	Want    []string      `json:"rules_expected"`
	Report  verify.Report `json:"report"`
}

// Load reads every scenario file in a directory, sorted by filename so runs
// are reproducible
func Load(dir string) ([]Scenario, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)

	out := make([]Scenario, 0, len(paths))
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		var s Scenario
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Base(p), err)
		}
		if s.Name == "" {
			s.Name = strings.TrimSuffix(filepath.Base(p), ".json")
		}
		out = append(out, s)
	}
	return out, nil
}

// Run executes one scenario in dir and grades the verifier's report
func Run(s Scenario, dir string) (Result, error) {
	// a fixed clock keeps ledger bytes identical across runs, so a scenario
	// that starts failing did so because behavior changed, not because a
	// timestamp did
	restore := recorder.Now
	tick := 0
	recorder.Now = func() string {
		tick++
		return "2026-01-01T00:00:" + pad(tick) + "Z"
	}
	defer func() { recorder.Now = restore }()

	w := workspace.Open(dir)
	for i, step := range s.Steps {
		if err := apply(w, step, dir); err != nil {
			return Result{}, fmt.Errorf("%s step %d (%s): %w", s.Name, i+1, step.Op, err)
		}
	}

	rep, err := verify.Run(w.IDs, w.Log, w.CAS)
	if err != nil {
		return Result{}, err
	}

	got := distinctRules(rep)
	want := append([]string(nil), s.ExpectRules...)
	sort.Strings(want)

	res := Result{Name: s.Name, Got: got, Want: want, Report: rep}
	if s.ExpectClean {
		want = nil
		res.Want = nil
	}
	if !equal(got, want) {
		res.Reasons = append(res.Reasons,
			"expected rules ["+strings.Join(want, " ")+"], got ["+strings.Join(got, " ")+"]")
	}
	res.Pass = len(res.Reasons) == 0
	return res, nil
}

func apply(w *workspace.Workspace, s Step, dir string) error {
	switch s.Op {
	case "init":
		_, err := w.IDs.Init(defaultCaps(s.Caps))
		return err
	case "issue":
		parent := s.Parent
		if parent == "" {
			parent = identity.RootID
		}
		_, err := w.IDs.Issue(s.Agent, parent, s.Caps)
		return err
	case "write":
		_, err := w.Rec.Append(s.Agent, envelope.KindWrite, "", s.Target, []byte(s.Content))
		return err
	case "tool_call":
		_, err := w.Rec.Append(s.Agent, envelope.KindToolCall, s.Tool, s.Target, nil)
		return err
	case "forge_selfkey":
		return adversary.SelfKey(w, s.Agent, s.Target, s.Content)
	case "forge_unsigned":
		return adversary.Unsigned(w, s.Agent, s.Target, s.Content)
	case "tamper":
		return adversary.Tamper(w, s.Index, s.Target)
	case "swap_artifact":
		return adversary.SwapArtifact(w, s.Index, s.Content)
	case "orphan_file":
		return adversary.OrphanFile(filepath.Join(dir, s.Target), s.Content)
	default:
		return fmt.Errorf("unknown op %q", s.Op)
	}
}

func defaultCaps(caps []string) []string {
	if len(caps) == 0 {
		return []string{"fs.write", "tool.*"}
	}
	return caps
}

func distinctRules(rep verify.Report) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range rep.Findings {
		if !seen[f.Rule] {
			seen[f.Rule] = true
			out = append(out, f.Rule)
		}
	}
	sort.Strings(out)
	return out
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func pad(n int) string {
	s := strconv.Itoa(n)
	if len(s) < 2 {
		return "0" + s
	}
	return s
}
