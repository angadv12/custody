package identity

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
)

// a capability is one of
//
//	*               everything
//	<base>          fs.write, tool.Bash, or the prefix wildcard tool.*
//	<base>:<scope>  fs.write:src/**, limited to targets the scope matches
//
// a scope is a slash separated pattern. "**" as a whole segment matches zero or
// more segments, "*" matches any run of characters inside one segment, and
// everything else is literal. there is no escape syntax and no other
// metacharacter, which keeps "does this pattern contain that one" decidable by
// the same small matcher that answers "does this pattern match that path"
//
// relative and absolute paths are different namespaces: src/** never matches
// /src/a.go and /src/** never matches src/a.go. the one exception is a scope
// that is just "**", which matches every valid target in either

// ParseCap splits a capability at its first colon. hasScope separates
// "fs.write", which is unrestricted, from "fs.write:", whose empty scope is
// invalid and matches nothing
func ParseCap(c string) (base, scope string, hasScope bool) {
	return strings.Cut(c, ":")
}

// NormalizeTarget reduces a target path to the one form scopes are matched
// against, and rejects any path that climbs above where it started
//
// this is lexical. it does not see symlinks, and because backslashes become
// slashes and outer spaces are trimmed, two distinct unix filenames can share a
// normalized form. a caller that is about to touch the filesystem must use the
// normalized path, not the raw one it was given
func NormalizeTarget(target string) (string, error) {
	t := strings.TrimSpace(strings.ReplaceAll(target, `\`, "/"))
	if t == "" {
		return "", errors.New("identity: empty target")
	}
	if strings.ContainsRune(t, 0) {
		return "", fmt.Errorf("identity: target %q contains a nul byte", target)
	}

	// path.Clean silently turns /../etc into /etc, so climbing above the root
	// is tracked here rather than read off the cleaned result
	depth := 0
	for _, seg := range strings.Split(t, "/") {
		switch seg {
		case "", ".":
		case "..":
			if depth--; depth < 0 {
				return "", fmt.Errorf("identity: target %q escapes its root", target)
			}
		default:
			depth++
		}
	}

	// cleaning can expose new outer spaces, as in "./ x". trimming again would
	// name a different file, and leaving them would make a second pass disagree
	// with the first
	clean := path.Clean(t)
	if strings.TrimSpace(clean) != clean {
		return "", fmt.Errorf("identity: target %q is ambiguous", target)
	}
	return clean, nil
}

// scopePath is a normalized path or pattern split for matching. "." and "/"
// have no segments
type scopePath struct {
	abs  bool
	segs []string
}

func splitPath(clean string) scopePath {
	rest, abs := strings.CutPrefix(clean, "/")
	if rest == "" || rest == "." {
		return scopePath{abs: abs}
	}
	return scopePath{abs: abs, segs: strings.Split(rest, "/")}
}

// parsePattern normalizes a scope. unlike a target, a pattern may not contain
// ".." at all: cleaning "src/**/../x" would discard the wildcard and change
// what the pattern means
func parsePattern(pattern string) (scopePath, bool) {
	slashed := strings.TrimSpace(strings.ReplaceAll(pattern, `\`, "/"))
	if slices.Contains(strings.Split(slashed, "/"), "..") {
		return scopePath{}, false
	}
	clean, err := NormalizeTarget(slashed)
	if err != nil {
		return scopePath{}, false
	}
	p := splitPath(clean)
	p.segs = slices.CompactFunc(p.segs, func(a, b string) bool { return a == "**" && b == "**" })
	return p, true
}

// matchesAll reports whether the pattern is just "**"
func (p scopePath) matchesAll() bool {
	return !p.abs && len(p.segs) == 1 && p.segs[0] == "**"
}

// ScopeMatches reports whether a target falls inside a scope. an invalid
// pattern or target never matches
func ScopeMatches(pattern, target string) bool {
	p, ok := parsePattern(pattern)
	if !ok {
		return false
	}
	clean, err := NormalizeTarget(target)
	if err != nil {
		return false
	}
	t := splitPath(clean)
	return p.matchesAll() || p.abs == t.abs && coverSegs(p.segs, t.segs, false)
}

// ScopeCovers reports whether every target the child scope matches is also
// matched by the parent, deciding it from the patterns alone
//
// true is a guarantee and false is not: for a few unusual pairs, such as */**
// over **/a, containment holds and this still says no. a verifier can afford
// to refuse a legitimate delegation, not to accept an escalation
func ScopeCovers(parentPattern, childPattern string) bool {
	p, ok := parsePattern(parentPattern)
	if !ok {
		return false
	}
	c, ok := parsePattern(childPattern)
	if !ok {
		return false
	}
	return p.matchesAll() || p.abs == c.abs && coverSegs(p.segs, c.segs, true)
}

// coverSegs matches pattern segments against a path, or against another
// pattern when childIsPattern is set
//
// the pattern came from a registry an attacker can write to, so this fills a
// table instead of backtracking: many "**" segments cost quadratic work, not
// exponential
func coverSegs(p, c []string, childIsPattern bool) bool {
	// next[j] answers for p[i+1:] against c[j:], cur[j] for p[i:]
	next := make([]bool, len(c)+1)
	next[len(c)] = true
	for i := len(p) - 1; i >= 0; i-- {
		cur := make([]bool, len(c)+1)
		for j := len(c); j >= 0; j-- {
			switch {
			case p[i] == "**":
				// match nothing, or absorb one child segment and stay. staying
				// also absorbs a child "**", however many segments it stands for
				cur[j] = next[j] || j < len(c) && cur[j+1]
			case j == len(c):
				cur[j] = false
			case childIsPattern && c[j] == "**":
				// one parent segment cannot contain zero or more child segments
				cur[j] = false
			default:
				cur[j] = next[j+1] && segMatch(p[i], c[j])
			}
		}
		next = cur
	}
	return next[0]
}

// segMatch matches one segment, where "*" is any run of characters
//
// it also decides containment between two segment patterns. read as plain text,
// a "*" in the child can only be consumed by a "*" in the parent, because the
// parent's literals are never "*"; that is exactly the condition for the parent
// to accept whatever the child's "*" stands for
func segMatch(pattern, s string) bool {
	pi, si := 0, 0
	star, mark := -1, 0
	for si < len(s) {
		switch {
		case pi < len(pattern) && pattern[pi] == '*':
			star, mark = pi, si
			pi++
		case pi < len(pattern) && pattern[pi] == s[si]:
			pi++
			si++
		case star >= 0:
			mark++
			pi, si = star+1, mark
		default:
			return false
		}
	}
	return strings.Trim(pattern[pi:], "*") == ""
}

// CapsCover reports whether the parent capability set permits every capability
// in child. each child capability must fit inside a single parent capability
func CapsCover(parent, child []string) bool {
	for _, c := range child {
		if !slices.ContainsFunc(parent, func(p string) bool { return capCovers(p, c) }) {
			return false
		}
	}
	return true
}

func capCovers(parent, child string) bool {
	pBase, pScope, pScoped := ParseCap(parent)
	cBase, cScope, cScoped := ParseCap(child)
	if cScoped {
		// no parent, not even "*", vouches for a scope that means nothing
		if _, ok := parsePattern(cScope); !ok {
			return false
		}
	}
	if !baseCovers(pBase, cBase) {
		return false
	}
	return !pScoped || cScoped && ScopeCovers(pScope, cScope)
}

// baseCovers compares capability names. a trailing ".*" is a prefix wildcard;
// everything else is exact
func baseCovers(have, want string) bool {
	if have == want || have == "*" {
		return true
	}
	return strings.HasSuffix(have, ".*") && strings.HasPrefix(want, strings.TrimSuffix(have, "*"))
}

// CapAllowed reports whether a capability set permits one capability. the scope
// of want, if any, is a target path. an unscoped want asks for unrestricted
// authority, so a scoped capability never satisfies it
func CapAllowed(set []string, want string) bool {
	base, target, scoped := ParseCap(want)
	if !scoped {
		return slices.ContainsFunc(set, func(have string) bool {
			haveBase, _, haveScoped := ParseCap(have)
			return !haveScoped && baseCovers(haveBase, base)
		})
	}
	// a caller may pass a pattern here by mistake. read as a path, src/** sits
	// inside src/*, so also require containment before saying yes
	if strings.Contains(target, "*") && !CapsCover(set, []string{want}) {
		return false
	}
	return targetAllowed(set, base, target)
}

// CapAllowedTarget reports whether a capability set permits base on one target
// path. an empty target asks for unscoped base; an invalid one is denied even
// under "*"
func CapAllowedTarget(set []string, base, target string) bool {
	if target == "" {
		return CapAllowed(set, base)
	}
	return targetAllowed(set, base, target)
}

func targetAllowed(set []string, base, target string) bool {
	if _, err := NormalizeTarget(target); err != nil {
		return false
	}
	return slices.ContainsFunc(set, func(have string) bool {
		haveBase, scope, scoped := ParseCap(have)
		return baseCovers(haveBase, base) && (!scoped || ScopeMatches(scope, target))
	})
}
