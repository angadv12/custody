package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/angadv12/custody/internal/identity"
)

// workspaceTarget rewrites the path a tool names into the form capabilities are
// scoped by: relative to root when the file is inside it, absolute when it is
// not. a path that climbs out therefore never looks like a workspace path
//
// symlinks are followed first. src/link/x is not under src when link points at
// /etc, and a host may name one directory by two paths. relative paths start
// at cwd, and an empty root leaves every path absolute
func workspaceTarget(raw, cwd, root string) (string, error) {
	if raw == "" {
		return "", nil
	}
	p := raw
	if !filepath.IsAbs(p) {
		base := cwd
		if base == "" {
			base = root
		}
		if base == "" {
			return identity.NormalizeTarget(raw)
		}
		p = filepath.Join(base, p)
	}
	p, err := physical(p)
	if err != nil {
		return "", err
	}
	if root != "" {
		realRoot, err := physical(root)
		if err != nil {
			return "", err
		}
		if rel, err := filepath.Rel(realRoot, p); err == nil && filepath.IsLocal(rel) {
			p = rel
		}
	}
	return unambiguous(filepath.ToSlash(p))
}

// exactPath is the absolute form of a path this process is about to write,
// refused when a capability check would read it as some other file
func exactPath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	return unambiguous(filepath.ToSlash(abs))
}

// unambiguous rejects a path that normalizing would turn into another file's
// name, as a backslash or an outer space does
func unambiguous(p string) (string, error) {
	norm, err := identity.NormalizeTarget(p)
	if err != nil {
		return "", err
	}
	if norm != p {
		return "", fmt.Errorf("target %q is ambiguous", p)
	}
	return p, nil
}

// physical is EvalSymlinks for a path whose last components may not exist yet
func physical(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	rest := ""
	for cur := abs; ; cur = filepath.Dir(cur) {
		real, err := filepath.EvalSymlinks(cur)
		if err == nil {
			return filepath.Join(real, rest), nil
		}
		if !errors.Is(err, fs.ErrNotExist) || cur == filepath.Dir(cur) {
			return "", err
		}
		// writing through a dangling link creates whatever it points at
		if _, err := os.Lstat(cur); err == nil {
			return "", fmt.Errorf("%s is a dangling symlink", cur)
		}
		rest = filepath.Join(filepath.Base(cur), rest)
	}
}

// withRelative adds the root relative form of every absolute path under root.
// targets reach the policy engine relative to the workspace, where an absolute
// pattern alone would never match them
func withRelative(paths []string, root string) []string {
	out := append([]string(nil), paths...)
	if root == "" {
		return out
	}
	var roots []string
	if abs, err := filepath.Abs(root); err == nil {
		roots = append(roots, abs)
	}
	if real, err := physical(root); err == nil {
		roots = append(roots, real)
	}
	for _, p := range paths {
		if !filepath.IsAbs(p) {
			continue
		}
		for _, r := range roots {
			if rel, err := filepath.Rel(r, p); err == nil && rel != "." && filepath.IsLocal(rel) {
				out = append(out, rel)
				break
			}
		}
	}
	return out
}

// literalGlob writes a path as a policy pattern. patterns have no escape
// character, so anything special becomes a one character wildcard: that can only
// deny too much, where a stray bracket would deny nothing
func literalGlob(p string) string {
	return strings.Map(func(r rune) rune {
		if strings.ContainsRune(`*?[]\`, r) {
			return '?'
		}
		return r
	}, p)
}
