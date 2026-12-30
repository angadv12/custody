package policy

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strconv"
	"strings"
)

// goSpawners are the functions that start a process without os/exec, by the
// import path that provides them. blocking only the obvious package would make
// the rule a suggestion
var goSpawners = map[string]map[string]bool{
	"os":                       {"StartProcess": true},
	"os/exec":                  {"Command": true, "CommandContext": true},
	"syscall":                  {"Exec": true, "ForkExec": true, "StartProcess": true},
	"golang.org/x/sys/unix":    {"Exec": true, "ForkExec": true},
	"golang.org/x/sys/windows": {"CreateProcess": true},
}

// inspectGo parses go source and reports the constructs a config blocks
//
// what decides is the content. a target ending in .go is always parsed, and so
// is anything that reads as go under another name, because renaming a file is
// free and the file can be renamed back after the gate has passed it
func inspectGo(cfg GoASTConfig, target string, src []byte) []Violation {
	if cfg == (GoASTConfig{}) {
		return nil
	}
	whole := looksLikeGo(src)
	if !whole && !strings.HasSuffix(strings.ToLower(target), ".go") {
		return nil
	}

	g := &goInspector{cfg: cfg, fset: token.NewFileSet(), seen: make(map[Violation]bool)}
	if whole {
		// a file with syntax errors still yields a partial tree. inspecting it
		// means a deliberate error cannot switch the check off
		g.inspect(parseGo(g.fset, src), false)
	} else {
		g.inspect(parseGoFragment(g.fset, src), true)
	}
	sort.SliceStable(g.found, func(i, j int) bool { return g.found[i].Line < g.found[j].Line })
	return g.found
}

// looksLikeGo reports whether the first thing after any comments is a package
// clause
func looksLikeGo(src []byte) bool {
	src = bytes.TrimPrefix(src, []byte("\ufeff"))
	for {
		src = bytes.TrimLeft(src, " \t\r\n")
		switch {
		case bytes.HasPrefix(src, []byte("//")):
			i := bytes.IndexByte(src, '\n')
			if i < 0 {
				return false
			}
			src = src[i:]
		case bytes.HasPrefix(src, []byte("/*")):
			i := bytes.Index(src, []byte("*/"))
			if i < 0 {
				return false
			}
			src = src[i+2:]
		default:
			rest, ok := bytes.CutPrefix(src, []byte("package"))
			return ok && len(rest) > 0 && strings.IndexByte(" \t\r\n/", rest[0]) >= 0
		}
	}
}

func parseGo(fset *token.FileSet, src []byte) *ast.File {
	f, _ := parser.ParseFile(fset, "", src, parser.ParseComments|parser.SkipObjectResolution|parser.AllErrors)
	return f
}

// goWrappers complete a fragment into a file. each opens on the first line, so
// line numbers still count from the start of the fragment
var goWrappers = []struct{ head, tail string }{
	{"package p;", ""},
	{"package p; import (", "\n)"},
	{"package p; func _() {", "\n}"},
}

// parseGoFragment parses what an Edit inserts, which may be declarations, lines
// of an import block or statements. nothing parses when the fragment cuts
// through a construct, and then the whole file is what has to be checked
func parseGoFragment(fset *token.FileSet, src []byte) *ast.File {
	for _, w := range goWrappers {
		wrapped := append(append([]byte(w.head), src...), w.tail...)
		f, err := parser.ParseFile(fset, "", wrapped, parser.ParseComments|parser.SkipObjectResolution)
		if err == nil {
			return f
		}
	}
	return parseGo(fset, append([]byte(goWrappers[0].head), src...))
}

type goInspector struct {
	cfg   GoASTConfig
	fset  *token.FileSet
	found []Violation
	seen  map[Violation]bool
}

func (g *goInspector) add(pos token.Pos, rule, detail string) {
	v := Violation{Rule: rule, Detail: detail, Line: g.fset.Position(pos).Line}
	if !g.seen[v] {
		g.seen[v] = true
		g.found = append(g.found, v)
	}
}

func (g *goInspector) inspect(f *ast.File, fragment bool) {
	if f == nil {
		return
	}
	names, dots := g.imports(f)
	if fragment {
		// the import is elsewhere in the file, so take the usual names at their
		// word unless the fragment rebinds them
		for name, p := range map[string]string{"exec": "os/exec", "os": "os", "syscall": "syscall", "unsafe": "unsafe"} {
			if _, bound := names[name]; !bound {
				names[name] = p
			}
		}
	}
	g.directives(f)

	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.FuncDecl:
			if g.cfg.BlockInit && n.Recv == nil && n.Name.Name == "init" {
				g.add(n.Pos(), RuleGoASTInit, "func init runs on import, before any caller can object")
			}
		case *ast.SelectorExpr:
			if id, ok := n.X.(*ast.Ident); ok {
				g.use(n.Pos(), names[id.Name], n.Sel.Name, fragment)
			}
		case *ast.CallExpr:
			// a dot import calls the function with no package in sight
			if id, ok := n.Fun.(*ast.Ident); ok {
				for _, p := range dots {
					g.use(n.Pos(), p, id.Name, false)
				}
			}
		}
		return true
	})
}

// imports reports blocked import specs and returns the local name of every
// import, plus the paths imported with a dot
func (g *goInspector) imports(f *ast.File) (names map[string]string, dots []string) {
	names = make(map[string]string, len(f.Imports))
	for _, spec := range f.Imports {
		p, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		name := p[strings.LastIndexByte(p, '/')+1:]
		if spec.Name != nil {
			name = spec.Name.Name
		}
		if name == "." {
			dots = append(dots, p)
		} else if name != "_" {
			names[name] = p
		}

		// the import alone is enough. exec.Cmd{} runs a program without calling
		// Command, and a blank import still runs the package's init
		switch {
		case p == "unsafe" && g.cfg.BlockUnsafe:
			g.add(spec.Pos(), RuleGoASTUnsafe, "imports unsafe")
		case p == "os/exec" && g.cfg.BlockExec:
			g.add(spec.Pos(), RuleGoASTExec, "imports os/exec")
		case p == "C" && g.cfg.BlockCgo:
			g.add(spec.Pos(), RuleGoASTCgo, `imports "C", which compiles c code`)
		case isSyscallPkg(p) && g.cfg.BlockSyscall:
			g.add(spec.Pos(), RuleGoASTSyscall, "imports "+p)
		}
	}
	return names, dots
}

func isSyscallPkg(p string) bool {
	return p == "syscall" || p == "plugin" || strings.HasPrefix(p, "golang.org/x/sys/")
}

// use reports a reference to a blocked name. inside a whole file the import has
// already been reported, so only process spawning is worth a line of its own
func (g *goInspector) use(pos token.Pos, pkg, sel string, fragment bool) {
	switch {
	case g.cfg.BlockExec && goSpawners[pkg][sel]:
		g.add(pos, RuleGoASTExec, "starts a process with "+pkg+"."+sel)
	case fragment && pkg == "unsafe" && g.cfg.BlockUnsafe && ast.IsExported(sel):
		g.add(pos, RuleGoASTUnsafe, "uses unsafe."+sel)
	case fragment && pkg == "syscall" && g.cfg.BlockSyscall && ast.IsExported(sel):
		g.add(pos, RuleGoASTSyscall, "uses syscall."+sel)
	}
}

// directives reports //go:linkname, which binds to a private symbol of another
// package. prose that mentions the directive does not start with it
func (g *goInspector) directives(f *ast.File) {
	if !g.cfg.BlockLinkname {
		return
	}
	for _, group := range f.Comments {
		for _, c := range group.List {
			rest, ok := strings.CutPrefix(c.Text, "//go:linkname")
			if ok && (rest == "" || rest[0] == ' ' || rest[0] == '\t') {
				g.add(c.Pos(), RuleGoASTLinkname, "go:linkname"+rest)
			}
		}
	}
}
