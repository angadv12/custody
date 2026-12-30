package main

import (
	"errors"
	"flag"
	"fmt"
	"strings"

	"github.com/angadv12/custody/internal/envelope"
	"github.com/angadv12/custody/internal/policy"
)

func policyFlag(fs *flag.FlagSet) *string {
	return fs.String("policy", "", "policy json, applied over the defaults")
}

// loadPolicy reads a policy, or the defaults when path is empty, for targets
// that will be named relative to root
func loadPolicy(path, root string) (policy.Config, error) {
	cfg := policy.DefaultConfig()
	if path != "" {
		var err error
		if cfg, err = policy.LoadConfig(path); err != nil {
			return policy.Config{}, err
		}
	}
	cfg.DeniedPaths = withRelative(cfg.DeniedPaths, root)
	cfg.Bash.ProtectedPaths = withRelative(cfg.Bash.ProtectedPaths, root)
	return cfg, nil
}

func policyEngine(path, root string) (*policy.Engine, error) {
	cfg, err := loadPolicy(path, root)
	if err != nil {
		return nil, err
	}
	return policy.New(cfg)
}

// describe writes one violation as rule, place and reason
func describe(v policy.Violation) string {
	if v.Line > 0 {
		return fmt.Sprintf("%s line %d: %s", v.Rule, v.Line, v.Detail)
	}
	return v.Rule + ": " + v.Detail
}

func describeAll(vs []policy.Violation) string {
	parts := make([]string, len(vs))
	for i, v := range vs {
		parts[i] = describe(v)
	}
	return strings.Join(parts, "; ")
}

// cmdGate asks the policy engine about an action without taking or recording it
func cmdGate(args []string) error {
	fs := flag.NewFlagSet("gate", flag.ExitOnError)
	target := fs.String("target", "", "path the action would touch")
	content := fs.String("content", "", "content the action would write")
	contentFile := fs.String("content-file", "", "read that content from this file")
	tool := fs.String("tool", "", "tool name, such as Write or Bash")
	command := fs.String("command", "", "shell command the action would run")
	policyPath := policyFlag(fs)
	asJSON := fs.Bool("json", false, "emit the verdict as json")
	if extra, err := parsePositional(fs, args); err != nil {
		return err
	} else if extra != "" {
		return fmt.Errorf("gate: unexpected argument %q", extra)
	}
	body, err := contentFlags(fs, *content, *contentFile)
	if err != nil {
		return err
	}
	if *target == "" && *command == "" && body == nil {
		return errors.New("gate needs --target, --command, --content or --content-file")
	}

	engine, err := policyEngine(*policyPath, ".")
	if err != nil {
		return err
	}
	in := policy.ActionInput{Kind: envelope.KindToolCall, Tool: *tool, Target: *target, Command: *command, Content: body}
	if body != nil {
		in.Kind = envelope.KindWrite
	}
	verdict := engine.Evaluate(in)

	switch {
	case *asJSON:
		if err := printJSON(verdict); err != nil {
			return err
		}
	case verdict.Allowed:
		fmt.Println("ALLOW")
	default:
		fmt.Println("DENY")
		for _, v := range verdict.Violations {
			fmt.Println("  " + describe(v))
		}
	}
	if !verdict.Allowed {
		return errFindings
	}
	return nil
}
