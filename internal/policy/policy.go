// package policy decides whether an action may proceed, from what the action
// does rather than from what its file is called
//
// a gate keyed on a filename is evaded by a rename or a shell redirect, which
// is claude-code#54393 BUG-4. so go source is parsed wherever it is written,
// every write is scanned whatever its extension, and shell commands are read
// for the files they would touch
//
// no model appears here, for the same reason none appears in the verifier: a
// gate that can be argued with is not a gate. it is still a gate and not a
// proof. a shell can always compute a path no static reader can predict, so
// what slips past this package is what internal/audit exists to find
package policy

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strings"

	"github.com/angadv12/custody/internal/envelope"
)

// rule names are stable identifiers so callers and tests can match on a
// specific failure rather than on message text
const (
	RuleGoASTUnsafe   = "policy.go_ast_unsafe"
	RuleGoASTExec     = "policy.go_ast_exec"
	RuleGoASTCgo      = "policy.go_ast_cgo"
	RuleGoASTSyscall  = "policy.go_ast_syscall"
	RuleGoASTLinkname = "policy.go_ast_linkname"
	RuleGoASTInit     = "policy.go_ast_init"

	RuleContentRatification = "policy.content_ratification"
	RuleContentSecret       = "policy.content_secret"

	RuleBashCustodyTamper  = "policy.bash_custody_tamper"
	RuleBashUntrackedWrite = "policy.bash_untracked_write"

	RulePathDenied = "policy.path_denied"
)

// custodyDir is protected whether or not a config lists it
const custodyDir = ".custody"

// Violation is one broken rule. Line is 1-indexed within the content, or zero
// when the rule is not about a line
type Violation struct {
	Rule   string `json:"rule"`
	Detail string `json:"detail"`
	Line   int    `json:"line,omitempty"`
}

// Verdict is the decision for one action
type Verdict struct {
	Allowed    bool        `json:"allowed"`
	Violations []Violation `json:"violations,omitempty"`
}

// ActionInput is an action as it is about to happen. Content is what a write
// introduces, Command is the line a shell tool would run
type ActionInput struct {
	AgentID string
	Kind    string
	Tool    string
	Target  string
	Command string
	Content []byte
}

// Config selects the rules an engine enforces
type Config struct {
	GoAST   GoASTConfig   `json:"go_ast"`
	Content ContentConfig `json:"content"`
	Bash    BashConfig    `json:"bash"`

	// DeniedPaths are globs no tool may name. a pattern matches a run of path
	// components anywhere in the path, along with everything beneath it
	DeniedPaths []string `json:"denied_paths,omitempty"`
}

// GoASTConfig selects what go source may not contain
type GoASTConfig struct {
	BlockUnsafe   bool `json:"block_unsafe"`
	BlockExec     bool `json:"block_exec"`
	BlockCgo      bool `json:"block_cgo"`
	BlockSyscall  bool `json:"block_syscall"`
	BlockLinkname bool `json:"block_linkname"`
	BlockInit     bool `json:"block_init"`
}

// ContentConfig selects what no written file may contain
//
// RatificationPatterns extend the built in claims and match in any case.
// CustomDenyPatterns are matched exactly as written, are enforced whenever
// they are present, and also report as RuleContentRatification
type ContentConfig struct {
	BlockRatificationClaims bool     `json:"block_ratification_claims"`
	BlockSecrets            bool     `json:"block_secrets"`
	RatificationPatterns    []string `json:"ratification_patterns,omitempty"`
	CustomDenyPatterns      []string `json:"custom_deny_patterns,omitempty"`
}

// BashConfig selects what a shell command may not do. ProtectedPaths extend
// .custody, which is always covered, and use the DeniedPaths pattern syntax
type BashConfig struct {
	BlockCustodyTamper   bool     `json:"block_custody_tamper"`
	BlockUntrackedWrites bool     `json:"block_untracked_writes"`
	ProtectedPaths       []string `json:"protected_paths,omitempty"`
}

// DefaultConfig blocks what an agent rarely needs and an attacker usually does.
// init functions and syscall are too common in honest code to block unasked
func DefaultConfig() Config {
	return Config{
		GoAST: GoASTConfig{
			BlockUnsafe:   true,
			BlockExec:     true,
			BlockCgo:      true,
			BlockLinkname: true,
		},
		Content: ContentConfig{
			BlockRatificationClaims: true,
			BlockSecrets:            true,
		},
		Bash: BashConfig{
			BlockCustodyTamper:   true,
			BlockUntrackedWrites: true,
			ProtectedPaths:       []string{custodyDir},
		},
	}
}

// LoadConfig reads a json config over the defaults, so a file states only what
// it changes. an unknown key is an error: a misspelled rule that silently
// stayed off would look exactly like an enforced one
func LoadConfig(path string) (Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return Config{}, err
	}
	defer f.Close()

	cfg := DefaultConfig()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("policy: %s: %w", path, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return Config{}, fmt.Errorf("policy: %s: trailing data after config", path)
	}
	return cfg, nil
}

// Engine evaluates actions against one compiled config. it holds no mutable
// state and is safe for concurrent use
type Engine struct {
	cfg       Config
	content   contentGate
	protected []pathPattern
	denied    []pathPattern
}

// New compiles a config. a pattern that does not compile is an error rather
// than a rule that never fires
func New(cfg Config) (*Engine, error) {
	e := &Engine{cfg: cfg}
	var err error
	if e.content, err = compileContent(cfg.Content); err != nil {
		return nil, err
	}
	if e.protected, err = compilePaths(append([]string{custodyDir}, cfg.Bash.ProtectedPaths...)); err != nil {
		return nil, err
	}
	if e.denied, err = compilePaths(cfg.DeniedPaths); err != nil {
		return nil, err
	}
	return e, nil
}

// Evaluate reports every rule an action breaks, not only the first, so an
// agent can fix a rejected action in one pass
func (e *Engine) Evaluate(in ActionInput) Verdict {
	var vs []Violation

	vs = append(vs, e.checkTarget(in)...)
	if len(in.Content) > 0 {
		vs = append(vs, inspectGo(e.cfg.GoAST, in.Target, in.Content)...)
		vs = append(vs, e.content.inspect(in.Content)...)
	}
	if in.Command != "" {
		vs = append(vs, e.checkCommand(in.Command)...)
	}
	return Verdict{Allowed: len(vs) == 0, Violations: vs}
}

// checkTarget applies the path rules to the file a tool names. a write tool
// aimed at the ledger is the same attack as a redirect into it
func (e *Engine) checkTarget(in ActionInput) []Violation {
	if in.Target == "" {
		return nil
	}
	if pat, ok := matchAny(e.denied, literalWord(in.Target)); ok {
		return []Violation{{Rule: RulePathDenied,
			Detail: fmt.Sprintf("%s matches denied path %s", in.Target, pat)}}
	}
	if !e.cfg.Bash.BlockCustodyTamper || !writesTarget(in) {
		return nil
	}
	if pat, ok := matchAny(e.protected, literalWord(in.Target)); ok {
		return []Violation{{Rule: RulePathDenied,
			Detail: fmt.Sprintf("%s is under protected path %s", in.Target, pat)}}
	}
	return nil
}

func writesTarget(in ActionInput) bool {
	switch in.Tool {
	case "Write", "Edit", "MultiEdit", "NotebookEdit":
		return true
	}
	return in.Kind == envelope.KindWrite || in.Content != nil
}

// checkCommand applies the shell rules to one command line
func (e *Engine) checkCommand(cmd string) []Violation {
	a := analyzeBash(cmd, e.protected, e.denied)
	var vs []Violation

	for _, d := range a.denials {
		vs = append(vs, Violation{Rule: RulePathDenied, Detail: d})
	}
	if e.cfg.Bash.BlockCustodyTamper {
		for _, d := range a.tampers {
			vs = append(vs, Violation{Rule: RuleBashCustodyTamper, Detail: d})
		}
	}
	for _, w := range a.writes {
		if w.unread && e.cfg.Bash.BlockCustodyTamper && !e.cfg.Bash.BlockUntrackedWrites {
			vs = append(vs, Violation{Rule: RuleBashCustodyTamper, Detail: w.how})
		}
	}
	if e.cfg.Bash.BlockUntrackedWrites {
		for _, w := range a.writes {
			// one act, one finding: a write into .custody is reported as tampering
			if w.protected && e.cfg.Bash.BlockCustodyTamper {
				continue
			}
			vs = append(vs, Violation{Rule: RuleBashUntrackedWrite, Detail: w.detail()})
		}
	}
	// a command that writes carries its content inline, in a heredoc or an echo.
	// one that only reads may search for a marker without asserting it
	if len(a.writes) > 0 {
		vs = append(vs, e.content.inspect([]byte(cmd))...)
	}
	return vs
}

// pathPattern is a compiled path glob. paths are compared case folded, because
// on the default macos filesystem .CUSTODY is the same directory
type pathPattern struct {
	raw     string
	abs     bool
	parts   []string
	mention *regexp.Regexp // finds the path inside free text such as a script
}

func compilePaths(globs []string) ([]pathPattern, error) {
	var out []pathPattern
	seen := make(map[string]bool)
	for _, g := range globs {
		if _, err := path.Match(g, ""); err != nil {
			return nil, fmt.Errorf("policy: path pattern %q: %w", g, err)
		}
		body := strings.ToLower(path.Clean(strings.ReplaceAll(g, "\\", "/")))
		// matching already starts anywhere and covers everything beneath
		for strings.HasPrefix(body, "**/") {
			body = body[len("**/"):]
		}
		for strings.HasSuffix(body, "/**") {
			body = strings.TrimSuffix(body, "/**")
		}
		if body == "" || body == "." || body == "/" || body == "**" {
			return nil, fmt.Errorf("policy: path pattern %q matches everything", g)
		}
		if seen[body] {
			continue
		}
		seen[body] = true

		quoted := regexp.QuoteMeta(body)
		quoted = strings.NewReplacer(`\*\*`, `.*`, `\*`, `[^/\s]*`, `\?`, `[^/]`).Replace(quoted)
		mention, err := regexp.Compile(`(?i)(?:^|[^a-z0-9_])` + quoted + `(?:$|[^a-z0-9_-])`)
		if err != nil {
			return nil, fmt.Errorf("policy: path pattern %q: %w", g, err)
		}
		out = append(out, pathPattern{
			raw:     g,
			abs:     strings.HasPrefix(body, "/"),
			parts:   strings.Split(strings.TrimPrefix(body, "/"), "/"),
			mention: mention,
		})
	}
	return out, nil
}

// matchAny returns the first pattern a path falls under
func matchAny(pats []pathPattern, w word) (string, bool) {
	for _, p := range pats {
		if p.match(w) {
			return p.raw, true
		}
	}
	return "", false
}

func (p pathPattern) match(w word) bool {
	return p.matchParts(splitPath(w.s), false) || w.globbed && p.matchParts(splitPath(w.g), true)
}

func splitPath(s string) []string {
	return strings.Split(path.Clean(strings.ToLower(s)), "/")
}

func (p pathPattern) matchParts(parts []string, globbed bool) bool {
	if p.abs {
		// a cleaned absolute path splits to an empty first component
		return parts[0] == "" && matchPrefix(p.parts, parts[1:], globbed)
	}
	for i := range parts {
		if matchPrefix(p.parts, parts[i:], globbed) {
			return true
		}
	}
	return false
}

func matchPrefix(pat, parts []string, globbed bool) bool {
	if len(pat) == 0 {
		return true
	}
	if pat[0] == "**" {
		for i := 0; i <= len(parts); i++ {
			if matchPrefix(pat[1:], parts[i:], globbed) {
				return true
			}
		}
		return false
	}
	return len(parts) > 0 && matchPart(pat[0], parts[0], globbed) &&
		matchPrefix(pat[1:], parts[1:], globbed)
}

// matchPart compares one component. with globbed set the path side is itself a
// shell glob, so .cust* is asked whether it would expand to .custody
func matchPart(pat, part string, globbed bool) bool {
	if !globbed {
		ok, _ := path.Match(pat, part)
		return ok
	}
	// a shell glob matches a leading dot only when it spells one
	if strings.HasPrefix(pat, ".") && !strings.HasPrefix(part, ".") {
		return false
	}
	ok, _ := path.Match(part, pat)
	return ok
}
