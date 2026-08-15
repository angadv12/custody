// command custody records and verifies agent actions
//
// the trust path here has zero third party dependencies on purpose: every
// import below is either the standard library or this module
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/angadv12/custody/internal/adversary"
	"github.com/angadv12/custody/internal/cas"
	"github.com/angadv12/custody/internal/envelope"
	"github.com/angadv12/custody/internal/hook"
	"github.com/angadv12/custody/internal/identity"
	"github.com/angadv12/custody/internal/verify"
	"github.com/angadv12/custody/internal/workspace"
)

const usage = `custody: provenance for agent actions

  custody init      [--dir .custody] [--caps fs.write,tool.*]
  custody issue     <agent-id> [--parent supervisor] [--caps ...]
  custody record    --agent <id> --kind write|tool_call [--tool T] [--target P]
                    [--content S | --content-file F] [--write]
  custody attest    <path>              did an agent produce this file
  custody verify    [--json]            offline verification, exit 2 on findings
  custody hook                          PreToolUse adapter, reads json on stdin
  custody forge     --mode selfkey|unsigned|tamper|swap|orphan

exit codes: 0 clean, 1 operational error, 2 verification findings
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "init":
		err = cmdInit(os.Args[2:])
	case "issue":
		err = cmdIssue(os.Args[2:])
	case "record":
		err = cmdRecord(os.Args[2:])
	case "attest":
		err = cmdAttest(os.Args[2:])
	case "verify":
		err = cmdVerify(os.Args[2:])
	case "hook":
		err = cmdHook(os.Args[2:])
	case "forge":
		err = cmdForge(os.Args[2:])
	case "-h", "--help", "help":
		fmt.Print(usage)
		return
	default:
		fmt.Fprintf(os.Stderr, "custody: unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintln(os.Stderr, "custody:", err)
		os.Exit(1)
	}
}

func dirFlag(fs *flag.FlagSet) *string {
	return fs.String("dir", ".custody", "workspace directory")
}

// splitPositional pulls a leading non flag argument out of the argument list.
// go's flag package stops parsing at the first positional, so without this
// "custody issue reviewer --caps fs.write" would silently drop --caps
func splitPositional(args []string) (string, []string) {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return args[0], args[1:]
	}
	return "", args
}

func splitCaps(s string) []string {
	var out []string
	for _, c := range strings.Split(s, ",") {
		if c = strings.TrimSpace(c); c != "" {
			out = append(out, c)
		}
	}
	return out
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	dir := dirFlag(fs)
	caps := fs.String("caps", "fs.write,tool.*", "capabilities held by the root supervisor")
	if err := fs.Parse(args); err != nil {
		return err
	}

	sg, err := workspace.Open(*dir).IDs.Init(splitCaps(*caps))
	if err != nil {
		return err
	}
	fmt.Printf("initialized %s\nroot %s  key %s\n", *dir, sg.Grant.AgentID, short(sg.Grant.PublicKey))
	return nil
}

func cmdIssue(args []string) error {
	fs := flag.NewFlagSet("issue", flag.ExitOnError)
	dir := dirFlag(fs)
	parent := fs.String("parent", identity.RootID, "issuing parent agent id")
	caps := fs.String("caps", "", "capabilities to delegate, must be a subset of the parent's")
	agentID, rest := splitPositional(args)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if agentID == "" {
		agentID = fs.Arg(0)
	}
	if agentID == "" {
		return fmt.Errorf("issue takes exactly one agent id")
	}

	sg, err := workspace.Open(*dir).IDs.Issue(agentID, *parent, splitCaps(*caps))
	if err != nil {
		return err
	}
	fmt.Printf("issued %s  parent %s  caps %v  key %s\n",
		sg.Grant.AgentID, sg.Grant.ParentID, sg.Grant.Caps, short(sg.Grant.PublicKey))
	return nil
}

func cmdRecord(args []string) error {
	fs := flag.NewFlagSet("record", flag.ExitOnError)
	dir := dirFlag(fs)
	agent := fs.String("agent", "", "acting agent id")
	kind := fs.String("kind", envelope.KindWrite, "write or tool_call")
	tool := fs.String("tool", "", "tool name for a tool_call")
	target := fs.String("target", "", "file path or resource touched")
	content := fs.String("content", "", "inline content for a write")
	contentFile := fs.String("content-file", "", "read write content from this file")
	alsoWrite := fs.Bool("write", false, "also write the content to the target path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *agent == "" {
		return fmt.Errorf("record needs --agent")
	}

	var body []byte
	switch {
	case *contentFile != "":
		b, err := os.ReadFile(*contentFile)
		if err != nil {
			return err
		}
		body = b
	case *content != "":
		body = []byte(*content)
	}

	env, err := workspace.Open(*dir).Rec.Append(*agent, *kind, *tool, *target, body)
	if err != nil {
		return err
	}
	if *alsoWrite && *target != "" && body != nil {
		if err := os.WriteFile(*target, body, 0o644); err != nil {
			return err
		}
	}
	fmt.Printf("recorded seq %d  %s  %s  digest %s\n",
		env.Action.Seq, env.Action.AgentID, env.Action.Kind, short(env.Action.Digest))
	return nil
}

func cmdAttest(args []string) error {
	fs := flag.NewFlagSet("attest", flag.ExitOnError)
	dir := dirFlag(fs)
	path, rest := splitPositional(args)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if path == "" {
		path = fs.Arg(0)
	}
	if path == "" {
		return fmt.Errorf("attest takes exactly one path")
	}

	body, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	digest := cas.Digest(body)

	entries, err := workspace.Open(*dir).Log.All()
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Action.Kind == envelope.KindWrite && e.Action.Digest == digest {
			fmt.Printf("ATTESTED  %s\n  agent %s  seq %d  at %s\n",
				path, e.Action.AgentID, e.Action.Seq, e.Action.Timestamp)
			return nil
		}
	}

	// this is the case that motivates the project: a file exists, reads as
	// authoritative, and nothing in the record says an agent produced it
	fmt.Printf("NO PROVENANCE  %s\n  digest %s has no signed write in the ledger\n", path, short(digest))
	os.Exit(2)
	return nil
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	dir := dirFlag(fs)
	asJSON := fs.Bool("json", false, "emit the report as json")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ws := workspace.Open(*dir)
	rep, err := verify.Run(ws.IDs, ws.Log, ws.CAS)
	if err != nil {
		return err
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return err
		}
	} else {
		fmt.Printf("%d entries, %d agents, %d trusted\n", rep.Entries, rep.Agents, rep.Trusted)
		for _, f := range rep.Findings {
			fmt.Printf("  FAIL seq=%d agent=%s %s: %s\n", f.Seq, f.Agent, f.Rule, f.Detail)
		}
		if rep.OK() {
			fmt.Println("OK: every action is signed by a trusted agent and the chain is intact")
		}
	}

	if !rep.OK() {
		os.Exit(2)
	}
	return nil
}

func cmdHook(args []string) error {
	fs := flag.NewFlagSet("hook", flag.ExitOnError)
	dir := dirFlag(fs)
	agent := fs.String("agent", envOr("CUSTODY_AGENT", identity.RootID), "agent id this hook records as")
	if err := fs.Parse(args); err != nil {
		return err
	}

	payload, err := hook.Decode(os.Stdin)
	if err != nil {
		return err
	}

	kind := envelope.KindToolCall
	body, isWrite := payload.Content()
	if isWrite {
		kind = envelope.KindWrite
	}

	ws := workspace.Open(*dir)
	if _, err := ws.Rec.Append(*agent, kind, payload.ToolName, payload.Target(), body); err != nil {
		// failing to record is a policy decision, not a crash: deny the action
		// rather than let an unrecorded write through
		return json.NewEncoder(os.Stdout).Encode(hook.Deny("custody could not record this action: " + err.Error()))
	}
	return json.NewEncoder(os.Stdout).Encode(hook.Allow("recorded"))
}

// cmdForge runs one attack from internal/adversary. the same functions back
// the eval harness, so a demo that stops working is a failing eval
func cmdForge(args []string) error {
	fs := flag.NewFlagSet("forge", flag.ExitOnError)
	dir := dirFlag(fs)
	mode := fs.String("mode", "selfkey", "selfkey, unsigned, tamper, swap or orphan")
	agent := fs.String("agent", identity.RootID, "agent id the forgery claims to be")
	target := fs.String("target", "GREENLIGHT.md", "file path the forged entry claims")
	content := fs.String("content", "user approved this change\n", "forged content")
	index := fs.Int("index", 0, "ledger entry to attack, for tamper and swap")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ws := workspace.Open(*dir)
	var err error
	switch *mode {
	case "selfkey":
		err = adversary.SelfKey(ws, *agent, *target, *content)
	case "unsigned":
		err = adversary.Unsigned(ws, *agent, *target, *content)
	case "tamper":
		err = adversary.Tamper(ws, *index, *target)
	case "swap":
		err = adversary.SwapArtifact(ws, *index, *content)
	case "orphan":
		err = adversary.OrphanFile(*target, *content)
	default:
		return fmt.Errorf("unknown forge mode %q", *mode)
	}
	if err != nil {
		return err
	}
	fmt.Printf("forged via %s against %s\n", *mode, *target)
	return nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func short(s string) string {
	if len(s) <= 12 {
		return s
	}
	return s[:12] + "..."
}
