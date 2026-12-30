package policy

import (
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// the analyzer reads a command line the way a shell would, far enough to know
// which files it names: quoting, separators, redirects, heredocs, variables the
// line itself assigns, substitutions, and scripts handed to an interpreter
//
// it does not run anything, so a path computed at run time, a script already on
// disk and a build tool's outputs are out of its reach. those are internal/
// audit's to find

const (
	// maxShellDepth bounds nesting of substitutions and of shells in shells
	maxShellDepth = 16
	// maxWork bounds the bytes produced by expansion or read more than once. a
	// line such as x=$x$x repeated would otherwise exhaust memory, and a hook
	// that times out is a hook that did not object
	maxWork = 1 << 20
	// maxLookahead bounds each scan for a closing delimiter
	maxLookahead = 4096
)

// ExtractBashTargets returns the paths a command line would write, move or
// delete, in order and without duplicates. a path is relative to where the
// command starts, so a leading cd is folded in. writes whose path cannot be
// read from the text are left out here but still fail Evaluate
func ExtractBashTargets(cmd string) []string {
	var out []string
	for _, w := range analyzeBash(cmd, nil, nil).writes {
		if w.path != "" {
			out = append(out, w.path)
		}
	}
	return out
}

// bashWrite is one file mutation. an empty path means the command writes
// somewhere the text does not say
type bashWrite struct {
	path      string
	how       string
	protected bool
	unread    bool // the analyzer gave up, so what the command touches is unknown
}

func (w bashWrite) detail() string {
	if w.path == "" {
		return w.how + " writes files the ledger would not record"
	}
	return fmt.Sprintf("%s writes %s, which the ledger would not record", w.how, w.path)
}

// word is one shell word after quote removal. g is the same word as a
// path.Match pattern, with metacharacters that were quoted escaped
type word struct {
	s, g    string
	globbed bool
	tainted bool // a substitution inside it names a protected path
}

func literalWord(s string) word { return word{s: s} }

// analysis collects what one command line would do
type analysis struct {
	protected, denied []pathPattern

	writes  []bashWrite
	tampers []string
	denials []string

	seen   map[string]bool // what is already recorded, by kind and path
	cwd    string
	depth  int
	budget int
}

func analyzeBash(cmd string, protected, denied []pathPattern) *analysis {
	a := &analysis{protected: protected, denied: denied, seen: map[string]bool{}, budget: maxWork}
	a.run(cmd, map[string]string{})
	return a
}

// run reads a script in a shell of its own, whose cd does not outlive it
func (a *analysis) run(script string, env map[string]string) {
	cwd := a.cwd
	a.source(script, env)
	a.cwd = cwd
}

// source reads a script in the current shell
func (a *analysis) source(script string, env map[string]string) {
	if a.depth >= maxShellDepth {
		a.giveUp()
		return
	}
	if a.depth > 0 && !a.spend(len(script)) {
		return
	}
	a.depth++
	defer func() { a.depth-- }()

	p := &shellParser{a: a, src: sentinelStrip.Replace(script), env: env}
	p.parse()
	for _, eval := range p.queue {
		eval()
	}
}

// first reports whether this is the first time a finding comes up
func (a *analysis) first(kind, key string) bool {
	key = kind + "\x00" + key
	if a.seen[key] {
		return false
	}
	a.seen[key] = true
	return true
}

// tamper records an operation on a protected path, once per path
func (a *analysis) tamper(p, format string, args ...any) {
	if a.first("tamper", p) {
		a.tampers = append(a.tampers, fmt.Sprintf(format, args...))
	}
}

// opaque records a write that cannot be located. not being able to read a
// command is a reason to stop it, not a reason to let it through
func (a *analysis) opaque(how string) {
	if a.first("opaque", how) {
		a.writes = append(a.writes, bashWrite{how: how})
	}
}

// spend draws on the work budget. once it is gone the command counts as
// unreadable, and the caller stops
func (a *analysis) spend(n int) bool {
	a.budget -= n
	if a.budget < 0 {
		a.giveUp()
	}
	return a.budget >= 0
}

func (a *analysis) giveUp() {
	a.budget = -1
	if a.first("opaque", "") {
		a.writes = append(a.writes, bashWrite{how: "a command too large or too nested to read", unread: true})
	}
}

// write records a mutation of the file a word names
func (a *analysis) write(w word, how string) {
	if w.s == "" || harmlessSink(w.s) {
		return
	}
	w = a.resolve(w)
	_, protected := matchAny(a.protected, w)
	if protected = protected || w.tainted; protected {
		a.tamper(w.s, "%s modifies %s", how, w.s)
	}
	if a.first("write", w.s) {
		a.writes = append(a.writes, bashWrite{path: w.s, how: how, protected: protected})
	}
}

// clone copies the variables for a subshell, on the expansion budget
func (a *analysis) clone(env map[string]string) map[string]string {
	if !a.spend(16 * len(env)) {
		return map[string]string{}
	}
	return maps.Clone(env)
}

func harmlessSink(p string) bool {
	switch p {
	case "/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty", "-":
		return true
	}
	return strings.HasPrefix(p, "/dev/fd/")
}

// resolve joins a relative word to the directory earlier cd commands moved to
func (a *analysis) resolve(w word) word {
	if a.cwd == "" || w.s == "" || strings.ContainsRune("/~$", rune(w.s[0])) {
		return w
	}
	w.s = path.Join(a.cwd, w.s)
	if w.globbed {
		w.g = path.Join(a.cwd, w.g)
	}
	return w
}

// mentions reports whether free text names a protected path
func (a *analysis) mentions(text string) bool {
	return slices.ContainsFunc(a.protected, func(p pathPattern) bool { return p.mention.MatchString(text) })
}

// shell parsing

// inside a word being built, an unquoted metacharacter is held as one of these
// so that it stays distinguishable from a quoted one until the word is done
const (
	markOpen  = '\x01' // {
	markComma = '\x02' // ,
	markClose = '\x03' // }
	markStar  = '\x04' // *
	markAny   = '\x05' // ?
	markSet   = '\x06' // [
)

var (
	sentinelStrip = strings.NewReplacer("\x01", "\x7f", "\x02", "\x7f", "\x03", "\x7f",
		"\x04", "\x7f", "\x05", "\x7f", "\x06", "\x7f")
	markOf    = map[byte]byte{'{': markOpen, ',': markComma, '}': markClose, '*': markStar, '?': markAny, '[': markSet}
	marksText = strings.NewReplacer("\x01", "{", "\x02", ",", "\x03", "}", "\x04", "*", "\x05", "?", "\x06", "[")
	marksGlob = strings.NewReplacer("\x06!", "[^", "\x01", "{", "\x02", ",", "\x03", "}", "\x04", "*", "\x05", "?", "\x06", "[",
		`\`, `\\`, "*", `\*`, "?", `\?`, "[", `\[`)
)

type redirect int

const (
	redirNone redirect = iota // the next word is an argument
	redirIn
	redirOut
	redirDup
	redirHeredoc
	redirHeredocTabs
	redirHereString
)

// command is one simple command, as parsed
type command struct {
	words     []word
	ins, outs []word
	stdin     *string  // heredoc or here-string
	prev      *command // the command piping into this one
	env       map[string]string
}

type heredoc struct {
	delim  string
	tabs   bool
	expand bool
	body   *string
}

// shellParser turns a script into evaluations. variables are resolved while
// parsing, since that is when the shell's order is known, and the commands are
// evaluated afterwards, since a heredoc body follows the line that uses it
type shellParser struct {
	a      *analysis
	src    string
	i      int
	env    map[string]string
	nested bool      // inside $( ), ending at the matching parenthesis
	scopes []*string // where each open ( ) started, restored when it closes
	cases  int
	inTest bool   // inside [[ ]], where < > && || are operators of the test
	array  string // the variable an a=( ... ) list is being read into
	listed int    // words of the command that precede the list

	cur     []byte
	inWord  bool
	quoted  bool
	tainted bool
	pend    redirect
	cmd     command
	prev    *command
	piped   bool
	docs    []heredoc
	queue   []func()
}

func (p *shellParser) peek(s string) bool { return strings.HasPrefix(p.src[p.i:], s) }

func (p *shellParser) literal(s string) {
	p.inWord = true
	p.cur = append(p.cur, s...)
}

func (p *shellParser) bare(c byte) {
	p.inWord = true
	if m, ok := markOf[c]; ok {
		c = m
	}
	p.cur = append(p.cur, c)
}

func (p *shellParser) parse() {
	for p.i < len(p.src) && p.a.budget >= 0 {
		c := p.src[p.i]
		switch {
		case c == '\\':
			if p.i+1 < len(p.src) && p.src[p.i+1] != '\n' {
				p.literal(p.src[p.i+1 : p.i+2])
				p.quoted = true
			}
			p.i += 2
		case c == '\'':
			p.singleQuote()
		case c == '"':
			p.i++
			p.inWord, p.quoted = true, true
			p.expandUntil('"')
		case c == '$':
			p.dollar(false)
		case c == '`':
			p.backtick()
		case c == ' ' || c == '\t' || c == '\r':
			p.endWord()
			p.i++
		case c == '\n':
			p.i++
			if p.array != "" {
				p.endWord()
				break
			}
			p.endCommand(false)
			p.readHeredocs()
		case c == '#' && !p.inWord:
			if j := strings.IndexByte(p.src[p.i:], '\n'); j >= 0 {
				p.i += j
			} else {
				p.i = len(p.src)
			}
		case p.peek("&>"):
			p.endWord()
			p.i += 2
			if p.peek(">") {
				p.i++
			}
			p.pend = redirOut
		case (c == '<' || c == '>') && !p.inTest:
			p.redirect()
		case (c == '&' || c == '|') && p.inTest && string(p.cur) != "]]":
			p.endWord()
			p.i++
		case c == ';' || c == '&':
			p.i++
			p.endCommand(false)
		case p.peek("||"):
			p.i += 2
			p.endCommand(false)
		case c == '|':
			p.i++
			if p.peek("&") {
				p.i++
			}
			p.endCommand(true)
		case p.peek("((") && !p.inWord && len(p.cmd.words) == 0 && p.isArith(p.src[p.i:]):
			p.i += 2
			p.arithmetic()
			p.cur, p.inWord = nil, false
		case c == '(' && arrayStart.Match(p.cur):
			p.i++
			p.array, p.listed = strings.TrimRight(string(p.cur), "+="), len(p.cmd.words)
			p.cur, p.inWord = nil, false
		case c == ')' && p.array != "":
			p.i++
			p.endWord()
			p.env[p.array] = joinWords(p.cmd.words[p.listed:], " ")
			p.cmd.words, p.array = p.cmd.words[:p.listed], ""
		case c == '(' && !p.inTest:
			p.i++
			p.endCommand(false)
			saved := new(string)
			p.queue = append(p.queue, func() { *saved = p.a.cwd })
			p.scopes = append(p.scopes, saved)
		case c == ')' && !p.inTest:
			p.i++
			p.endWord()
			if n := len(p.scopes); n > 0 {
				p.endCommand(false)
				saved := p.scopes[n-1]
				p.scopes = p.scopes[:n-1]
				p.queue = append(p.queue, func() { p.a.cwd = *saved })
				break
			}
			if p.cases > 0 && !(len(p.cmd.words) > 0 && p.cmd.words[0].s == "esac") {
				p.cmd = command{} // a case pattern, not a command
				break
			}
			p.endCommand(false)
			if p.nested {
				return
			}
		default:
			p.bare(c)
			p.i++
		}
	}
	p.endCommand(false)
}

// isArithmetic tells (( )) from a subshell that starts with a subshell.
// it returns whether s starts an arithmetic block and how many bytes it scanned
func isArithmetic(s string) (bool, int) {
	depth := 0
	n := min(len(s), maxLookahead)
	for i := 0; i < n; i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			if depth--; depth == 1 {
				return strings.HasPrefix(s[i+1:], ")"), i + 1
			}
		}
	}
	return false, n
}

// arithmetic consumes an expression up to its )). > is a comparison in there,
// but a substitution still runs
func (p *shellParser) arithmetic() {
	depth := 0
	for p.i < len(p.src) && p.a.budget >= 0 {
		switch c := p.src[p.i]; {
		case c == '$':
			p.dollar(true)
			continue
		case c == '`':
			p.backtick()
			continue
		case c == '(':
			depth++
		case c == ')':
			if depth == 0 {
				p.i += 2
				return
			}
			depth--
		}
		p.i++
	}
}

func (p *shellParser) singleQuote() {
	p.inWord, p.quoted = true, true
	rest := p.src[p.i+1:]
	end := strings.IndexByte(rest, '\'')
	if end < 0 {
		end = len(rest)
	}
	p.literal(rest[:end])
	p.i += end + 2
}

// expandUntil reads double quoted text up to its terminator, or to the end of
// the source when end is zero, as in a heredoc body
func (p *shellParser) expandUntil(end byte) {
	for p.i < len(p.src) && p.a.budget >= 0 {
		c := p.src[p.i]
		switch {
		case c == end && end != 0:
			p.i++
			return
		case c == '\\' && p.i+1 < len(p.src):
			next := p.src[p.i+1]
			if strings.IndexByte("$`\"\\\n", next) < 0 {
				p.literal(`\`)
			}
			if next != '\n' {
				p.literal(string(next))
			}
			p.i += 2
		case c == '$':
			p.dollar(true)
		case c == '`':
			p.backtick()
		default:
			p.literal(p.src[p.i : p.i+1])
			p.i++
		}
	}
}

func (p *shellParser) isArith(s string) bool {
	ok, scanned := isArithmetic(s)
	if !ok {
		p.a.spend(scanned)
	}
	return ok
}

func (p *shellParser) dollar(quoted bool) {
	rest := p.src[p.i+1:]
	switch {
	case strings.HasPrefix(rest, "((") && p.isArith(rest):
		p.i += 3
		p.literal("$((")
		p.arithmetic()
		p.literal("))")
	case strings.HasPrefix(rest, "("):
		p.substitution("")
	case strings.HasPrefix(rest, "{"):
		p.parameter(quoted)
	case strings.HasPrefix(rest, "'") && !quoted:
		p.ansiQuote()
	case strings.HasPrefix(rest, `"`) && !quoted:
		p.i++
	default:
		name := varName.FindString(rest)
		p.i += 1 + len(name)
		if val, ok := p.env[name]; ok && name != "" {
			p.expand(val, quoted)
		} else {
			p.literal("$" + name)
		}
	}
}

var varName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*`)

// expand inserts a variable's value. unquoted, a shell splits it into words
// and expands its globs
func (p *shellParser) expand(val string, quoted bool) {
	if !p.a.spend(len(val)) {
		p.literal("$")
		return
	}
	if strings.Contains(val, "$(") || strings.Contains(val, "`") {
		p.tainted = p.tainted || p.a.mentions(val)
	}
	if quoted {
		p.literal(val)
		return
	}
	for i, field := range strings.Fields(val) {
		if i > 0 {
			tainted := p.tainted
			p.endWord()
			p.tainted = tainted
		}
		for j := range len(field) {
			p.bare(field[j])
		}
	}
}

// parameter reads ${...}
func (p *shellParser) parameter(quoted bool) {
	start, depth, end := p.i+2, 1, -1
	for j := start; j < min(len(p.src), start+maxLookahead); j++ {
		if c := p.src[j]; c == '\\' {
			j++
		} else if c == '{' {
			depth++
		} else if c == '}' {
			if depth--; depth == 0 {
				end = j
				break
			}
		}
	}
	if end < 0 {
		p.a.spend(min(len(p.src)-start, maxLookahead))
		p.literal("$")
		p.i++
		return
	}
	raw := p.src[p.i : end+1]
	name := varName.FindString(p.src[start:end])
	op := p.src[start+len(name) : end]
	p.i = end + 1

	// a default value may itself run commands
	if strings.Contains(op, "$(") || strings.Contains(op, "`") {
		p.later(": " + op)
		p.tainted = p.tainted || p.a.mentions(op)
	}
	val, set := p.env[name]
	switch {
	case name == "":
		p.literal(raw)
	case strings.HasPrefix(strings.TrimPrefix(op, ":"), "+"):
		p.expand(unquoteWord(strings.TrimLeft(op, ":+")), quoted)
	case set && val != "":
		// "${a[@]}" is one word per element even when quoted
		p.expand(val, quoted && !strings.HasPrefix(op, "["))
	case defaultOp.MatchString(op):
		p.expand(unquoteWord(strings.TrimLeft(op, ":-=")), quoted)
	default:
		p.literal(raw)
	}
}

var defaultOp = regexp.MustCompile(`^:?[-=]`)

func unquoteWord(s string) string { return strings.NewReplacer(`"`, "", "'", "").Replace(s) }

// ansiQuote reads $'...', whose escapes can spell any path
func (p *shellParser) ansiQuote() {
	p.inWord, p.quoted = true, true
	p.i += 2
	for p.i < len(p.src) && p.a.budget >= 0 {
		c := p.src[p.i]
		p.i++
		if c == '\'' {
			return
		}
		if c != '\\' || p.i >= len(p.src) {
			p.literal(string([]byte{c}))
			continue
		}
		if m := ansiEscape.FindStringSubmatch(p.src[p.i:]); m != nil {
			base, digits := 16, m[1]+m[2]
			if m[3] != "" {
				base, digits = 8, m[3]
			}
			n, _ := strconv.ParseUint(digits, base, 32)
			if m[2] != "" {
				p.literal(string(rune(n)))
			} else {
				p.literal(string([]byte{byte(n)}))
			}
			p.i += len(m[0])
			continue
		}
		c = p.src[p.i]
		p.i++
		if k := strings.IndexByte("nrt", c); k >= 0 {
			c = "\n\r\t"[k]
		}
		p.literal(string([]byte{c}))
	}
}

var ansiEscape = regexp.MustCompile(`^(?:x([0-9A-Fa-f]{1,2})|[uU]([0-9A-Fa-f]{1,8})|([0-7]{1,3}))`)

// substitution reads $(...), <(...) or >(...) by parsing on from here until the
// parenthesis that closes it, so quotes and heredocs inside need no special care
func (p *shellParser) substitution(as string) {
	start := p.i
	if p.a.depth >= maxShellDepth || p.a.budget < 0 {
		p.a.giveUp()
		p.i = len(p.src)
		return
	}
	sub := &shellParser{a: p.a, src: p.src, i: p.i + 2, env: p.a.clone(p.env), nested: true}
	p.a.depth++
	sub.parse()
	p.a.depth--
	p.i = min(sub.i, len(p.src))
	if p.a.budget < 0 {
		return
	}

	text := p.src[start:p.i]
	p.a.spend(len(text))
	if as == "" {
		as = text
	}
	p.literal(as)
	p.tainted = p.tainted || p.a.mentions(text)
	p.scoped(func() {
		for _, eval := range sub.queue {
			eval()
		}
	})
}

func (p *shellParser) backtick() {
	rest := p.src[p.i+1:]
	end := 0
	for end < len(rest) && rest[end] != '`' {
		if rest[end] == '\\' {
			end++
		}
		end++
	}
	end = min(end, len(rest))
	body := strings.NewReplacer("\\`", "`", `\\`, `\`, `\$`, "$").Replace(rest[:end])
	p.i += end + 2
	p.literal("`" + body + "`")
	p.tainted = p.tainted || p.a.mentions(body)
	p.later(body)
}

// later queues a script that runs in a subshell at this point in the line
func (p *shellParser) later(script string) {
	env := p.a.clone(p.env)
	p.scoped(func() { p.a.run(script, env) })
}

func (p *shellParser) scoped(f func()) {
	p.queue = append(p.queue, func() {
		cwd := p.a.cwd
		f()
		p.a.cwd = cwd
	})
}

func (p *shellParser) redirect() {
	// a number or {name} directly before the operator is a descriptor
	if raw := string(p.cur); p.inWord && !p.quoted && descriptor.MatchString(raw) {
		p.cur, p.inWord = nil, false
	}
	p.endWord()
	if p.peek("<(") || p.peek(">(") {
		p.substitution("/dev/fd/63")
		return
	}
	for _, r := range redirects {
		if p.peek(r.op) {
			p.i += len(r.op)
			p.pend = r.kind
			return
		}
	}
}

var descriptor = regexp.MustCompile(`^(?:[0-9]+|\x01\w+\x03)$`)

// redirects are ordered so that a longer operator is tried before its prefix
var redirects = []struct {
	op   string
	kind redirect
}{
	{"<<<", redirHereString}, {"<<-", redirHeredocTabs}, {"<<", redirHeredoc},
	{"<&", redirDup}, {"<>", redirOut}, {"<", redirIn},
	{">>", redirOut}, {">|", redirOut}, {">&", redirDup}, {">", redirOut},
}

var dupTarget = regexp.MustCompile(`^(?:[0-9]*-?|\$.*)$`)

func (p *shellParser) endWord() {
	if !p.inWord {
		return
	}
	raw, quoted, tainted, pend := string(p.cur), p.quoted, p.tainted, p.pend
	p.cur, p.inWord, p.quoted, p.tainted, p.pend = nil, false, false, false, redirNone

	if pend == redirHeredoc || pend == redirHeredocTabs {
		body := new(string)
		p.cmd.stdin = body
		p.docs = append(p.docs, heredoc{delim: marksText.Replace(raw),
			tabs: pend == redirHeredocTabs, expand: !quoted, body: body})
		return
	}
	for _, r := range p.a.braces(raw) {
		w := word{s: marksText.Replace(r), tainted: tainted}
		if strings.ContainsAny(r, "\x04\x05\x06") {
			w.globbed, w.g = true, marksGlob.Replace(r)
		}
		switch pend {
		case redirNone:
			p.cmd.words = append(p.cmd.words, w)
			if w.s == "[[" || w.s == "]]" {
				p.inTest = w.s == "[["
			}
		case redirIn:
			p.cmd.ins = append(p.cmd.ins, w)
		case redirOut:
			p.cmd.outs = append(p.cmd.outs, w)
		case redirDup:
			// >&2 copies a descriptor, >&file is a redirect
			if !dupTarget.MatchString(w.s) {
				p.cmd.outs = append(p.cmd.outs, w)
			}
		case redirHereString:
			p.cmd.stdin = &w.s
		}
	}
}

// braces expands {a,b} in a marked word
func (a *analysis) braces(raw string) []string {
	for start := 0; ; {
		open := strings.IndexByte(raw[start:], markOpen)
		if open < 0 {
			return []string{raw}
		}
		open += start
		var cuts []int
		depth, end := 0, -1
	scan:
		for j := open; j < len(raw); j++ {
			switch raw[j] {
			case markOpen:
				depth++
			case markComma:
				if depth == 1 {
					cuts = append(cuts, j)
				}
			case markClose:
				if depth--; depth == 0 {
					end = j
					break scan
				}
			}
		}
		if end < 0 {
			// rescanning after each unclosed brace is quadratic, so it is paid for
			a.spend(len(raw) - open)
		}
		if a.budget < 0 {
			return []string{raw}
		}
		if end < 0 || len(cuts) == 0 {
			start = open + 1
			continue
		}
		var out []string
		from := open + 1
		for _, cut := range append(cuts, end) {
			if !a.spend(len(raw)) {
				return []string{raw}
			}
			out = append(out, a.braces(raw[:open]+raw[from:cut]+raw[end+1:])...)
			from = cut + 1
		}
		return out
	}
}

func (p *shellParser) readHeredocs() {
	for _, d := range p.docs {
		var body strings.Builder
		for p.i < len(p.src) {
			line, _, more := strings.Cut(p.src[p.i:], "\n")
			text := line
			if d.tabs {
				text = strings.TrimLeft(line, "\t")
			}
			if text == d.delim {
				p.i = min(p.i+len(line)+1, len(p.src))
				break
			}
			// bash accepts the parenthesis of an enclosing $( ) on this line
			if p.nested && strings.HasPrefix(text, d.delim+")") {
				p.i += len(line) - len(text) + len(d.delim)
				break
			}
			body.WriteString(text + "\n")
			p.i += len(line)
			if more {
				p.i++
			}
		}
		*d.body = body.String()
		if d.expand {
			sub := &shellParser{a: p.a, src: *d.body, env: p.env}
			sub.expandUntil(0)
			*d.body = marksText.Replace(string(sub.cur))
			p.queue = append(p.queue, sub.queue...)
		}
	}
	p.docs = nil
}

var (
	assignment = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)(\+?=)`)
	arrayStart = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*\+?=$`)
	reserved   = set("if then else elif fi do done while until ! { } coproc in")
	declares   = set("export declare typeset local readonly")
)

func set(words string) map[string]bool {
	m := make(map[string]bool)
	for _, w := range strings.Fields(words) {
		m[w] = true
	}
	return m
}

// endCommand closes the current command, applies its assignments and queues it
func (p *shellParser) endCommand(piped bool) {
	p.endWord()
	c := p.cmd
	p.cmd, p.pend, p.inTest, p.array = command{}, redirNone, false, ""
	if len(c.words)+len(c.ins)+len(c.outs) == 0 {
		p.piped = p.piped || piped
		return
	}
	if p.piped {
		c.prev = p.prev
	}
	p.piped, p.prev = piped, &c

	if len(c.words) > 0 && declares[c.words[0].s] {
		for _, w := range c.words[1:] {
			p.assign(w)
		}
	}
	var assigned []word
	for len(c.words) > 0 {
		w := c.words[0]
		if w.s == "for" || w.s == "select" {
			p.loopVariable(c.words)
			c.words = nil
			break
		}
		if w.s == "case" {
			p.cases++
			c.words = nil
			break
		}
		if w.s == "function" && len(c.words) > 1 {
			c.words = c.words[1:] // and the name, below
		} else if w.s == "esac" {
			p.cases = max(0, p.cases-1)
		} else if assignment.MatchString(w.s) {
			assigned = append(assigned, w)
		} else if !reserved[w.s] {
			break
		}
		c.words = c.words[1:]
	}
	if len(c.words) == 0 {
		for _, w := range assigned {
			p.assign(w)
		}
	}
	// a single quoted script handed to a shell expands with today's variables
	if slices.ContainsFunc(c.words, func(w word) bool { return strings.Contains(w.s, "$") }) {
		c.env = p.a.clone(p.env)
	}
	p.queue = append(p.queue, func() { p.a.eval(&c) })
}

func (p *shellParser) assign(w word) {
	m := assignment.FindStringSubmatch(w.s)
	if m == nil {
		return
	}
	val := w.s[len(m[0]):]
	if m[2] == "+=" {
		val = p.env[m[1]] + val
	}
	p.env[m[1]] = val
}

// loopVariable binds a for loop's variable to one item. the body is read once,
// so the item that matters most is the one that stands for the rest
func (p *shellParser) loopVariable(words []word) {
	if len(words) < 4 || words[2].s != "in" {
		return
	}
	pick := words[3]
	for _, w := range words[3:] {
		if _, ok := matchAny(p.a.protected, w); ok {
			pick = w
			break
		}
	}
	p.env[words[1].s] = pick.s
}

// command evaluation

// readers cannot modify the files they are given, so they may name a protected
// path. anything not listed is assumed to write
var readers = set(`ls cat head tail less more grep egrep fgrep rg ag ack stat file wc
	diff cmp comm jq du df sha1sum sha256sum sha512sum shasum md5sum cksum b2sum
	echo printf test [ [[ true false : read cut tr nl column fold od hexdump
	strings pwd which type realpath readlink basename dirname export declare typeset
	local readonly set unset return exit sleep date cd pushd popd`)

// listers name a file without revealing its bytes, which for a signing key is
// the difference that matters
var listers = set("ls stat test [ [[ echo printf file du cd pushd find git")

var custodyKeys = func() []pathPattern {
	pats, err := compilePaths([]string{custodyDir + "/keys"})
	if err != nil {
		panic(err)
	}
	return pats
}()

// forms returns the paths an argument may carry: itself, or the value of a
// flag or of a key=value operand
func (a *analysis) forms(w word) []word {
	var out []word
	add := func(cut int) {
		v := word{s: w.s[cut:], tainted: w.tainted}
		if w.globbed {
			if _, g, ok := strings.Cut(w.g, "="); ok && w.s[cut-1] == '=' {
				v.g, v.globbed = g, true
			}
		}
		out = append(out, v)
	}
	flag := strings.HasPrefix(w.s, "-")
	if !flag {
		out = append(out, a.resolve(w))
	} else if len(w.s) > 2 && w.s[1] != '-' {
		add(2)
	}
	if eq := strings.IndexByte(w.s, '='); eq >= 0 {
		add(eq + 1)
	}
	return out
}

// touching returns the path form of an argument that falls under a pattern
func (a *analysis) touching(pats []pathPattern, w word) (string, bool) {
	for _, f := range a.forms(w) {
		if _, ok := matchAny(pats, f); ok {
			return f.s, true
		}
	}
	return "", false
}

func (a *analysis) deny(w word) {
	for _, f := range a.forms(w) {
		if pat, ok := matchAny(a.denied, f); ok {
			if a.first("denied", f.s) {
				a.denials = append(a.denials, fmt.Sprintf("%s matches denied path %s", f.s, pat))
			}
		}
	}
}

func (a *analysis) eval(c *command) {
	for _, w := range c.ins {
		a.deny(w)
		if p, ok := a.touching(custodyKeys, w); ok {
			a.tamper(p, "redirect reads signing key %s", p)
		}
	}
	for _, w := range c.outs {
		a.deny(w)
		a.write(w, "redirect")
	}
	a.exec(c, c.words)
}

// exec judges one command once wrappers such as sudo are peeled off it
func (a *analysis) exec(c *command, words []word) {
	words, xargs := unwrap(words)
	if len(words) == 0 {
		return
	}
	name, args := strings.ToLower(path.Base(words[0].s)), words[1:]

	switch {
	case name == "cd" || name == "pushd":
		a.chdir(args)
		return
	case name == "eval":
		a.source(joinWords(args, " "), c.scriptEnv())
		return
	case shells[name]:
		if a.shell(c, args) {
			return
		}
	}

	if name != "echo" && name != "printf" {
		for _, w := range words {
			a.deny(w)
		}
	}
	a.checkProtected(c, name, words, xargs)

	if a.mutate(c, name, args) && xargs {
		a.opaque("xargs " + name)
	}
}

func (a *analysis) checkProtected(c *command, name string, words []word, xargs bool) {
	args := words[1:]
	if name == "custody" && len(args) > 0 && args[0].s == "forge" {
		a.tamper("forge", "custody forge writes a forged ledger entry")
		return
	}
	if reads(name, args) {
		if !listers[name] {
			for _, w := range args {
				if p, ok := a.touching(custodyKeys, w); ok {
					a.tamper(p, "%s reads signing key %s", name, p)
				}
			}
		}
		return
	}

	for i, w := range words {
		if i > 0 && (strings.HasPrefix(w.s, "--exclude") || words[i-1].s == "--exclude") {
			continue
		}
		if name == "git" && i > 0 && gitMessage.MatchString(words[i-1].s) {
			continue
		}
		if p, ok := a.touching(a.protected, w); ok {
			a.tamper(p, "%s operates on %s", name, p)
		} else if w.tainted && strings.HasPrefix(name, "ch") {
			a.tamper(w.s, "%s operates on %s", name, w.s) // chmod, chown, chgrp
		}
	}
	if xargs {
		for prev := c.prev; prev != nil; prev = prev.prev {
			if a.feeds(prev) {
				a.tamper("xargs", "%s receives a protected path through xargs", name)
			}
		}
	}

	f := parseFlags(args, "", "")
	recursive := f.has("r", "R", "recursive")
	switch {
	case recursive && (name == "rm" || name == "chmod" || name == "chown" || name == "chgrp"):
		for _, w := range f.ops {
			if p := a.resolve(w).s; aboveWorkspace.MatchString(path.Clean(p)) {
				a.tamper(p, "%s recurses over %s, which holds %s", name, w.s, custodyDir)
			}
		}
	case name == "git" && gitCommand(args) == "clean" && f.has("x", "X") && !f.has("n", "dry-run"):
		a.tamper("clean", "git clean removes ignored files, which include %s", custodyDir)
	}
}

var gitMessage = regexp.MustCompile(`^(?:-[a-zA-Z]*m|--message)$`)

// aboveWorkspace matches a directory that contains .custody wherever the
// command is run from
var aboveWorkspace = regexp.MustCompile(`^(?:/|\.|\.\.(?:/\.\.)*|\$PWD|\$\{PWD\}|\$\(pwd\)|` + "`pwd`" + `)$`)

// feeds reports whether a pipeline stage passes on a protected path
func (a *analysis) feeds(c *command) bool {
	if c.stdin != nil && a.mentions(*c.stdin) {
		return true
	}
	// grep -v .custody is how an honest pipeline leaves it out
	if len(c.words) > 0 && strings.HasSuffix(c.words[0].s, "grep") && parseFlags(c.words[1:], "", "").has("v", "invert-match") {
		return false
	}
	return slices.ContainsFunc(c.words, func(w word) bool {
		_, ok := a.touching(a.protected, w)
		return ok
	})
}

// reads reports whether a command only reads what it names
func reads(name string, args []word) bool {
	switch name {
	case "custody", "custody-eval":
		return true
	case "git":
		return gitReaders[gitCommand(args)] && !parseFlags(args, "", "").has("output")
	case "go":
		// go run is unwrapped before it gets here, which leaves build outputs
		return !slices.ContainsFunc(args, func(w word) bool { return strings.HasPrefix(w.s, "-o") })
	case "sed":
		return !parseFlags(args, "efl", "i").has("i", "in-place")
	case "awk", "gawk", "mawk", "nawk":
		return !slices.ContainsFunc(args, func(w word) bool { return w.s == "inplace" })
	case "sort":
		return !parseFlags(args, "oktST", "").has("o", "output")
	case "find":
		return !slices.ContainsFunc(args, func(w word) bool { return findActions[w.s] })
	}
	return readers[name]
}

var (
	gitReaders = set(`status log diff show ls-files ls-tree grep blame check-ignore
		rev-parse rev-list cat-file describe branch remote fetch shortlog help version`)
	findActions = set("-delete -exec -execdir -ok -okdir -fprint -fprint0 -fprintf -fls")
)

// gitCommand returns the subcommand, past git's own options
func gitCommand(args []word) string {
	if ops := parseFlags(args, "Cc", "").ops; len(ops) > 0 {
		return ops[0].s
	}
	return ""
}

func (a *analysis) chdir(args []word) {
	ops := parseFlags(args, "", "").ops
	if len(ops) == 0 {
		a.cwd = "~"
	} else if ops[0].s != "-" {
		a.cwd = path.Clean(a.resolve(ops[0]).s)
		if a.cwd == "." {
			a.cwd = ""
		}
	}
}

// wrappers run the command that follows them. valued lists the short options
// that take an argument, skip the operands before the command
var wrappers = map[string]struct {
	valued string
	skip   int
}{
	"sudo": {"ugpChDRrtTU", 0}, "doas": {"uC", 0}, "env": {"uC", 0}, "nohup": {}, "command": {},
	"builtin": {}, "exec": {"a", 0}, "time": {"fo", 0}, "nice": {"n", 0}, "ionice": {"cnp", 0},
	"timeout": {"ks", 1}, "gtimeout": {"ks", 1}, "stdbuf": {"ioe", 0}, "setsid": {}, "busybox": {},
	"xargs": {"ILnPsdEa", 0}, "gxargs": {"ILnPsdEa", 0},
}

// unwrap returns the innermost command and whether xargs feeds it
func unwrap(words []word) (inner []word, xargs bool) {
	for len(words) > 0 {
		name := path.Base(words[0].s)
		wr, ok := wrappers[name]
		skip := wr.skip
		if name == "go" && len(words) > 1 && words[1].s == "run" {
			ok, skip = true, 1
		}
		if !ok {
			break
		}
		xargs = xargs || strings.HasSuffix(name, "xargs")
		words = words[1:]
		for len(words) > 0 {
			w := words[0].s
			if strings.HasPrefix(w, "-") && w != "-" {
				if name == "command" && (w == "-v" || w == "-V") {
					return nil, xargs
				}
				words = words[1:]
				if w == "--" {
					break
				}
				if w[1] != '-' && strings.IndexByte(wr.valued, w[len(w)-1]) >= 0 && len(words) > 0 {
					words = words[1:]
				}
			} else if name == "env" && assignment.MatchString(w) {
				words = words[1:]
			} else if skip > 0 {
				skip--
				words = words[1:]
			} else {
				break
			}
		}
	}
	return words, xargs
}

// flags is a parsed argument list. vals and on are keyed without dashes
type flags struct {
	ops  []word
	vals map[string][]word
	on   map[string]bool
}

func (f flags) has(names ...string) bool {
	return slices.ContainsFunc(names, func(n string) bool { return f.on[n] })
}

// longValued are the long options, across the commands below, whose value may
// be the next argument
var longValued = set(`target-directory suffix size reference expression file output
	output-document eval print require mode owner group rsh date lines`)

// parseFlags splits arguments the way getopt does. valued lists the short
// options that take an argument, optional those that take only an attached one
func parseFlags(args []word, valued, optional string) flags {
	f := flags{vals: map[string][]word{}, on: map[string]bool{}}
	for i := 0; i < len(args); i++ {
		w := args[i]
		switch {
		case w.s == "--":
			f.ops = append(f.ops, args[i+1:]...)
			return f
		case strings.HasPrefix(w.s, "--"):
			name, val, attached := strings.Cut(w.s[2:], "=")
			f.on[name] = true
			if attached {
				f.vals[name] = append(f.vals[name], word{s: val, tainted: w.tainted})
			} else if longValued[name] && i+1 < len(args) {
				i++
				f.vals[name] = append(f.vals[name], args[i])
			}
		case len(w.s) > 1 && w.s[0] == '-':
			for j := 1; j < len(w.s); j++ {
				name := w.s[j : j+1]
				f.on[name] = true
				if strings.Contains(optional, name) {
					break
				}
				if !strings.Contains(valued, name) {
					continue
				}
				if j+1 < len(w.s) {
					f.vals[name] = append(f.vals[name], word{s: w.s[j+1:], tainted: w.tainted})
				} else if i+1 < len(args) {
					i++
					f.vals[name] = append(f.vals[name], args[i])
				}
				break
			}
		case w.s != "": // sed -i '' on bsd passes an empty suffix
			f.ops = append(f.ops, w)
		}
	}
	return f
}

func joinWords(words []word, sep string) string {
	parts := make([]string, len(words))
	for i, w := range words {
		parts[i] = w.s
	}
	return strings.Join(parts, sep)
}

// mutate records the files a command changes and reports whether it is one
// that changes files
func (a *analysis) mutate(c *command, name string, args []word) bool {
	all := func(ws []word) {
		for _, w := range ws {
			a.write(w, name)
		}
	}
	// destination is -t, or the last operand when there is something to copy
	destination := func(f flags) {
		if into := append(f.vals["t"], f.vals["target-directory"]...); len(into) > 0 {
			all(into)
		} else if n := len(f.ops); n > 1 {
			all(f.ops[n-1:])
		}
	}
	// editInPlace is the file list after an inline script, when one is given
	// as an operand rather than with -e
	editInPlace := func(f flags) {
		ops := f.ops
		if len(f.vals["e"])+len(f.vals["E"])+len(f.vals["f"])+len(f.vals["expression"])+len(f.vals["file"]) == 0 && len(ops) > 0 {
			ops = ops[1:]
		}
		all(ops)
	}

	switch name {
	case "rm", "unlink", "rmdir", "tee":
		all(parseFlags(args, "", "").ops)
	case "shred":
		all(parseFlags(args, "ns", "").ops)
	case "touch":
		all(parseFlags(args, "dtr", "").ops)
	case "truncate":
		all(parseFlags(args, "sr", "").ops)
	case "mv":
		// the source stops existing, which is a change to it as well
		f := parseFlags(args, "tS", "")
		if into := append(f.vals["t"], f.vals["target-directory"]...); len(into) > 0 {
			all(into)
		}
		all(f.ops)
	case "cp":
		destination(parseFlags(args, "tS", ""))
	case "install":
		destination(parseFlags(args, "mogtS", ""))
	case "ln":
		f := parseFlags(args, "tS", "")
		if len(f.ops) == 1 && !f.has("t", "target-directory") {
			all([]word{{s: path.Base(f.ops[0].s)}})
		}
		destination(f)
	case "rsync", "scp":
		f := parseFlags(args, "eBfTMiFPo", "")
		if n := len(f.ops); n > 1 && !remotePath.MatchString(f.ops[n-1].s) {
			all(f.ops[n-1:])
		}
	case "dd":
		for _, w := range args {
			if to, ok := strings.CutPrefix(w.s, "of="); ok {
				a.write(word{s: to, tainted: w.tainted}, name)
			}
		}
	case "sort":
		f := parseFlags(args, "oktST", "")
		all(append(f.vals["o"], f.vals["output"]...))
		return f.has("o", "output")
	case "curl":
		f := parseFlags(args, "oHdXuAbceFTmwxCKErYyzQPUt", "")
		all(append(f.vals["o"], f.vals["output"]...))
		if f.has("O", "remote-name", "remote-name-all") {
			a.opaque("curl -O")
		}
		return false
	case "wget":
		f := parseFlags(args, "OPoaUietTwQlARDIXB", "")
		out := append(f.vals["O"], f.vals["output-document"]...)
		all(out)
		if len(out) == 0 && !f.has("spider", "version", "help") {
			a.opaque("wget")
		}
		return false
	case "patch":
		a.opaque("patch")
	case "git":
		if sub := gitCommand(args); sub != "apply" && sub != "am" || parseFlags(args, "", "").has("check", "stat") {
			return false
		}
		a.opaque("git apply")
	case "sed":
		f := parseFlags(args, "efl", "i")
		if !f.has("i", "in-place") {
			return false
		}
		editInPlace(f)
	case "awk", "gawk", "mawk", "nawk":
		a.awk(c, args)
		return false
	case "find":
		a.find(c, args)
		return false
	default:
		f, ok := interpreterFlags(name, args)
		if !ok {
			return false
		}
		if (name == "perl" || name == "ruby") && f.has("i") {
			editInPlace(f)
			return true
		}
		a.interpreter(c, name, f)
		return false
	}
	return true
}

var remotePath = regexp.MustCompile(`^[^/]+:`)

func (a *analysis) awk(c *command, args []word) {
	f := parseFlags(args, "Fvfi", "")
	if len(f.ops) == 0 {
		return
	}
	if slices.ContainsFunc(f.vals["i"], func(w word) bool { return w.s == "inplace" }) {
		for _, w := range f.ops[1:] {
			a.write(w, "awk")
		}
	}
	for _, m := range awkWrite.FindAllStringSubmatch(f.ops[0].s, -1) {
		a.write(word{s: m[1]}, "awk")
	}
	for _, m := range awkSystem.FindAllStringSubmatch(f.ops[0].s, -1) {
		a.run(m[1], c.scriptEnv())
	}
}

var (
	awkWrite  = regexp.MustCompile(`\bprintf?\b[^;}\n]*>\s*"([^"]+)"`)
	awkSystem = regexp.MustCompile(`\bsystem\(\s*"([^"]+)"`)
)

func (a *analysis) find(c *command, args []word) {
	n := 0
	for n < len(args) && !strings.HasPrefix(args[n].s, "-") && args[n].s != "(" && args[n].s != "!" {
		n++
	}
	roots, expr := args[:n], args[n:]
	if n == 0 {
		roots = []word{{s: "."}}
	}
	for i := 0; i < len(expr); i++ {
		switch expr[i].s {
		case "-delete":
			for _, r := range roots {
				a.write(r, "find -delete")
			}
		case "-fprint", "-fprint0", "-fprintf", "-fls":
			if i++; i < len(expr) {
				a.write(expr[i], "find")
			}
		case "-exec", "-execdir", "-ok", "-okdir":
			start := i + 1
			for i++; i < len(expr) && expr[i].s != ";" && expr[i].s != "+"; i++ {
			}
			for _, r := range roots {
				sub := slices.Clone(expr[start:min(i, len(expr))])
				for k := range sub {
					if strings.Contains(sub[k].s, "{}") {
						sub[k] = word{s: strings.ReplaceAll(sub[k].s, "{}", path.Join(r.s, "{}"))}
					}
				}
				a.exec(c, sub)
			}
		}
	}
}

// scripts handed to another program

var shells = set("sh bash zsh dash ksh ash fish")

func (c *command) scriptEnv() map[string]string {
	if c.env == nil {
		return map[string]string{}
	}
	return maps.Clone(c.env)
}

// shell follows a script given to a shell as text, and reports whether it was
func (a *analysis) shell(c *command, args []word) bool {
	f := parseFlags(args, "oO", "")
	if f.has("c") {
		if len(f.ops) > 0 {
			a.run(f.ops[0].s, c.scriptEnv())
		}
		return true
	}
	if !f.has("s") && len(f.ops) > 0 && f.ops[0].s != "-" && f.ops[0].s != "/dev/stdin" {
		return false
	}
	if script, ok := c.input(); ok {
		a.run(script, c.scriptEnv())
	} else if c.prev != nil {
		a.opaque("a shell reading its script from another command")
	}
	return true
}

// input returns what a command reads on stdin, when the line spells it out
func (c *command) input() (string, bool) {
	if c.stdin != nil {
		return *c.stdin, true
	}
	if c.prev == nil || len(c.prev.words) == 0 {
		return "", false
	}
	args := c.prev.words[1:]
	switch path.Base(c.prev.words[0].s) {
	case "echo":
		for len(args) > 0 && strings.HasPrefix(args[0].s, "-") {
			args = args[1:]
		}
		return strings.ReplaceAll(joinWords(args, " "), `\n`, "\n"), true
	case "printf":
		return strings.ReplaceAll(joinWords(args, "\n"), `\n`, "\n"), true
	case "cat":
		if c.prev.stdin != nil {
			return *c.prev.stdin, true
		}
	}
	return "", false
}

var pythonName = regexp.MustCompile(`^(?:python|pypy)[0-9.]*$`)

// interpreterFlags parses the options of a program that takes scripts inline
func interpreterFlags(name string, args []word) (flags, bool) {
	switch {
	case pythonName.MatchString(name):
		return parseFlags(args, "cmWX", ""), true
	case name == "perl":
		return parseFlags(args, "eEI", "i0lMmFCdDx"), true
	case name == "ruby":
		return parseFlags(args, "eIrC", "i0FEKTWx"), true
	case name == "node" || name == "bun" || name == "deno":
		return parseFlags(args, "epr", ""), true
	case name == "php":
		return parseFlags(args, "rdcf", ""), true
	}
	return flags{}, false
}

func (a *analysis) interpreter(c *command, name string, f flags) {
	var scripts []word
	for _, flag := range []string{"c", "e", "E", "p", "eval", "print"} {
		scripts = append(scripts, f.vals[flag]...)
	}
	switch {
	case name == "php":
		scripts = f.vals["r"]
	case name == "deno" && len(f.ops) > 1 && f.ops[0].s == "eval":
		scripts = f.ops[1:2]
	}
	if len(scripts) == 0 && !f.has("m") && (len(f.ops) == 0 || f.ops[0].s == "-") {
		if script, ok := c.input(); ok {
			scripts = []word{{s: script}}
		}
	}
	for _, s := range scripts {
		a.inline(s.s, "inline "+name)
	}
}

// inlineCall finds every call in a script, with its qualifier when it has one
var inlineCall = regexp.MustCompile(`(?:(\w+)\s*\.\s*)?\b(\w+)\s*\(`)

// inlineWriters map a function that changes a file to the argument naming it.
// qualified ones are common words, trusted only after a file module's name
var (
	inlineModules   = set("os shutil fs fsp fsPromises promises File FileUtils Deno")
	inlineQualified = map[string]int{
		"remove": 0, "unlink": 0, "rmdir": 0, "removedirs": 0, "truncate": 0, "rm": 0, "rm_rf": 0, "rm_f": 0,
		"delete": 0, "touch": 0, "binwrite": 0, "writeTextFile": 0, "rename": 1, "replace": 1, "link": 1,
		"symlink": 1, "copy": 1, "copy2": 1, "copytree": 1, "move": 1, "mv": 1, "cp": 1, "cp_r": 1,
	}
	inlineBare = map[string]int{
		"writeFile": 0, "writeFileSync": 0, "appendFile": 0, "appendFileSync": 0, "createWriteStream": 0,
		"unlinkSync": 0, "rmSync": 0, "rmdirSync": 0, "truncateSync": 0, "file_put_contents": 0, "rmtree": 0,
		"renameSync": 1, "copyFile": 1, "copyFileSync": 1, "copyfile": 1, "cpSync": 1, "symlinkSync": 1, "linkSync": 1,
	}
	// inlineMethods act on the path object they are called on
	inlineMethods = set("write_text write_bytes touch unlink hardlink_to symlink_to")
	inlineShells  = set(`system popen Popen run call check_call check_output getoutput
		execSync execFileSync spawnSync spawn execFile shell_exec passthru`)

	openMode   = regexp.MustCompile(`^(?:mode\s*=\s*)?['"]([rwaxbtU+<>]+)['"]$`)
	perlOpen   = regexp.MustCompile(`^['"]\s*\+?>>?\s*([^'"\s]+)['"]$`)
	openFlags  = regexp.MustCompile(`O_(?:WRONLY|RDWR|CREAT|APPEND|TRUNC)`)
	identifier = regexp.MustCompile(`^[$]?[A-Za-z_]\w*$`)
	pathObject = regexp.MustCompile(`\bPath\(\s*['"]([^'"]+)['"]\s*\)\s*\.\s*$`)
	perlBare   = regexp.MustCompile(`\b(?:unlink|open\s+\w+\s*,)\s*['"]\s*(?:\+?>>?)?\s*([^'"\s]+)['"]`)
)

// inline scans a script in another language for calls that change files. it is
// a pattern match rather than a parse, so it errs toward reporting, and any
// mention of a protected path is enough
func (a *analysis) inline(script, how string) {
	if a.mentions(script) {
		a.tamper(how, "%s names a protected path", how)
	}
	at := func(arg string) {
		if s, ok := stringLiteral(arg); ok && s != "" {
			a.write(word{s: s}, how)
		} else {
			a.opaque(how)
		}
	}
	for _, m := range inlineCall.FindAllStringSubmatchIndex(script, -1) {
		name := script[m[4]:m[5]]
		before := script[max(0, m[4]-maxLookahead):m[4]]
		qualifier := ""
		if m[2] >= 0 {
			qualifier = script[m[2]:m[3]]
		}
		method := strings.HasSuffix(strings.TrimSpace(before), ".")
		args := callArgs(script[m[1]:])
		arg := func(i int) string {
			if i < len(args) {
				return args[i]
			}
			return ""
		}

		switch qi, qok := inlineQualified[name]; {
		case name == "open" || name == "fopen" || name == "openSync":
			a.inlineOpen(before, args, method, at)
		case qok && inlineModules[qualifier]:
			at(arg(qi))
		case name == "write" && (qualifier == "File" || qualifier == "IO" || qualifier == "Bun"):
			at(arg(0))
		case method && inlineMethods[name]:
			if p := pathObject.FindStringSubmatch(before); p != nil {
				a.write(word{s: p[1]}, how)
			} else {
				a.opaque(how)
			}
		case inlineShells[name]:
			var parts []string
			for _, s := range args[:min(2, len(args))] {
				if !assignment.MatchString(s) {
					parts = append(parts, literalsIn(s)...)
				}
			}
			a.run(strings.Join(parts, " "), map[string]string{})
		default:
			if i, ok := inlineBare[name]; ok {
				at(arg(i))
			}
		}
	}
	if how == "inline perl" {
		for _, m := range perlBare.FindAllStringSubmatch(script, -1) {
			a.write(word{s: m[1]}, how)
		}
	}
}

// inlineOpen decides whether an open call asks for write access
func (a *analysis) inlineOpen(before string, args []string, method bool, at func(string)) {
	writesMode := func(s string) bool {
		m := openMode.FindStringSubmatch(s)
		return m != nil && strings.ContainsAny(m[1], "wax+>")
	}
	for i, s := range args {
		switch {
		case i == 0:
			// Path("x").open("w") takes the mode first
			if method && len(args) == 1 && writesMode(s) {
				if p := pathObject.FindStringSubmatch(before); p != nil {
					at("'" + p[1] + "'")
				} else {
					at("")
				}
				return
			}
		case perlOpen.MatchString(s):
			at("'" + perlOpen.FindStringSubmatch(s)[1] + "'")
			return
		case writesMode(s):
			if strings.Contains(s, ">") && len(args) > i+1 {
				at(args[i+1]) // perl's three argument form
			} else {
				at(args[0])
			}
			return
		case openFlags.MatchString(s), i == 1 && !method && identifier.MatchString(s):
			at(args[0])
			return
		}
	}
}

// callArgs splits the arguments of a call, given the text after its opening
// parenthesis
func callArgs(s string) []string {
	var args []string
	depth, start := 0, 0
	var quote byte
	for i := 0; i < min(len(s), maxLookahead); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"' || c == '`':
			quote = c
		case c == '(' || c == '[' || c == '{':
			depth++
		case (c == ')' || c == ']' || c == '}') && depth > 0:
			depth--
		case c == ')' || c == ',' && depth == 0:
			if arg := strings.TrimSpace(s[start:i]); arg != "" {
				args = append(args, arg)
			}
			if c == ')' {
				return args
			}
			start = i + 1
		}
	}
	return args
}

var literalText = regexp.MustCompile("'([^']*)'|\"([^\"]*)\"|`([^`]*)`")

// stringLiteral returns the value of an expression that is one string literal
func stringLiteral(s string) (string, bool) {
	s = strings.TrimLeft(s, "rbufRBUF")
	m := literalText.FindStringSubmatch(s)
	if m == nil || m[0] != s {
		return "", false
	}
	return m[1] + m[2] + m[3], true
}

func literalsIn(s string) []string {
	var out []string
	for _, m := range literalText.FindAllStringSubmatch(s, -1) {
		out = append(out, m[1]+m[2]+m[3])
	}
	return out
}
