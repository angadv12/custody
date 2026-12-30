// command custody records and verifies agent actions
//
// the trust path here has zero third party dependencies on purpose: every
// import below is either the standard library or this module
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/angadv12/custody/internal/adversary"
	"github.com/angadv12/custody/internal/cas"
	"github.com/angadv12/custody/internal/checkpoint"
	"github.com/angadv12/custody/internal/envelope"
	"github.com/angadv12/custody/internal/identity"
	"github.com/angadv12/custody/internal/signer"
	"github.com/angadv12/custody/internal/verify"
	"github.com/angadv12/custody/internal/workspace"
)

const usage = `custody: provenance for agent actions

identities
  custody init         [--caps fs.write,tool.*]
  custody issue        <agent-id> [--parent supervisor] [--caps fs.write:src/**]
                       [--ttl 1h | --expires-at RFC3339]
  custody revoke       <agent-id> [--by supervisor] [--reason "..."]

recording
  custody record       --agent <id> --kind write|tool_call [--tool T] [--target P]
                       [--content S | --content-file F] [--write]
  custody hook         [--agent A] [--policy policy.json] [--no-gate]
                       [--workspace-root DIR]
                       PreToolUse and PostToolUse adapter, reads json on stdin
  custody gate         [--target P] [--content S | --content-file F] [--tool T]
                       [--command CMD] [--policy policy.json] [--json]
  custody serve        --keys-dir DIR --socket SOCK [--workspace-root .] [--bootstrap]
                       [--caps ...] [--policy policy.json] [--witness witness.json]
                       [--auto-checkpoint N]
                       signing daemon, so agents never hold their keys

checking
  custody checkpoint   [--out witness.json]
  custody verify       [--checkpoint witness.json] [--json]
  custody prove        --seq N [--out proof.json]
  custody verify-proof <proof.json> [--root-key BASE64]
  custody audit        [workspace-dir] [--ignore a,b] [--json]
  custody attest       <path>

attacking, to see what checking catches
  custody forge        --mode MODE
                       new entries:  selfkey, unsigned   [--agent A] [--target P] [--content S]
                       old entries:  tamper              [--index I] [--target P]
                                     truncate            [--drop N]
                                     rewrite             [--index I] [--target P] [--content S]
                       artifacts:    swap                [--index I] [--content S]
                                     orphan              [--target P] [--content S]
                       checkpoints:  checkpoint-key, checkpoint-sig, checkpoint-equivocate
                       rewrite and checkpoint-equivocate play an attacker who has
                       the private keys in --dir

every command but gate takes --dir (default .custody). commands that sign take
--keys-dir to find private keys outside --dir, or --socket and --token to have a
daemon sign instead. CUSTODY_SOCKET and CUSTODY_TOKEN set those two, and are
better than --token, which other processes can read off the command line

exit codes: 0 clean, 1 operational error, 2 verification, audit or policy findings
`

// errFindings ends a command that ran correctly and has already printed what it
// found wrong
var errFindings = errors.New("findings reported")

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
	case "revoke":
		err = cmdRevoke(os.Args[2:])
	case "record":
		err = cmdRecord(os.Args[2:])
	case "attest":
		err = cmdAttest(os.Args[2:])
	case "verify":
		err = cmdVerify(os.Args[2:])
	case "hook":
		err = cmdHook(os.Args[2:])
	case "gate":
		err = cmdGate(os.Args[2:])
	case "serve":
		err = cmdServe(os.Args[2:])
	case "checkpoint":
		err = cmdCheckpoint(os.Args[2:])
	case "prove":
		err = cmdProve(os.Args[2:])
	case "verify-proof":
		err = cmdVerifyProof(os.Args[2:])
	case "audit":
		err = cmdAudit(os.Args[2:])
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
		if !errors.Is(err, errFindings) {
			fmt.Fprintln(os.Stderr, "custody:", err)
		}
		os.Exit(exitCode(err))
	}
}

// exitCode separates evidence of a problem from a failure to look. a policy
// denial or a ledger that lost entries is a finding whether this process or the
// daemon noticed it
func exitCode(err error) int {
	var api *signer.APIError
	switch {
	case errors.Is(err, errFindings), errors.Is(err, checkpoint.ErrRollback):
		return 2
	case errors.As(err, &api) && (api.Code == signer.CodePolicyDenied || api.Code == signer.CodeLedgerTampered):
		return 2
	}
	return 1
}

func dirFlag(fs *flag.FlagSet) *string {
	return fs.String("dir", ".custody", "workspace directory")
}

func keysFlag(fs *flag.FlagSet) *string {
	return fs.String("keys-dir", "", "private keys directory, default <dir>/keys")
}

// given reports whether a flag was set on the command line, as opposed to
// holding its default
func given(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) { found = found || f.Name == name })
	return found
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

// parsePositional parses a command that takes at most one positional argument,
// before or after its flags. anything left over is an error, because a flag that
// follows a second positional would otherwise be dropped without a word
func parsePositional(fs *flag.FlagSet, args []string) (string, error) {
	pos, rest := splitPositional(args)
	if err := fs.Parse(rest); err != nil {
		return "", err
	}
	left := fs.Args()
	if pos == "" && len(left) > 0 {
		pos, left = left[0], left[1:]
		// go stops at the positional, so flags after it still need a pass
		if err := fs.Parse(left); err != nil {
			return "", err
		}
		left = fs.Args()
	}
	if len(left) > 0 {
		return "", fmt.Errorf("%s: unexpected argument %q", fs.Name(), left[0])
	}
	return pos, nil
}

func splitList(s string) []string {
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
	dir, keys := dirFlag(fs), keysFlag(fs)
	caps := fs.String("caps", "fs.write,tool.*", "capabilities held by the root supervisor")
	if err := fs.Parse(args); err != nil {
		return err
	}

	sg, err := workspace.OpenWithKeysDir(*dir, *keys).IDs.Init(splitList(*caps))
	if err != nil {
		return err
	}
	fmt.Printf("initialized %s\nroot %s  key %s\n", *dir, sg.Grant.AgentID, short(sg.Grant.PublicKey))
	// an auditor needs the whole key, and needs it from here rather than from
	// the registry an attacker could have rewritten since
	fmt.Printf("root_key=%s\n", sg.Grant.PublicKey)
	return nil
}

func cmdIssue(args []string) error {
	fs := flag.NewFlagSet("issue", flag.ExitOnError)
	dir, keys := dirFlag(fs), keysFlag(fs)
	parent := fs.String("parent", identity.RootID, "issuing parent agent id; with a daemon, always the token's agent")
	caps := fs.String("caps", "", "capabilities to delegate, must be a subset of the parent's")
	ttl := fs.String("ttl", "", "lifetime of the grant, such as 1h or 30m")
	expiresAt := fs.String("expires-at", "", "RFC3339 time the grant expires")
	remote := remoteFlags(fs)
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
	expiry, err := grantExpiry(*ttl, *expiresAt)
	if err != nil {
		return err
	}

	var sg identity.SignedGrant
	token := ""
	if client := remote.client(); client != nil {
		ctx, cancel := remoteContext()
		defer cancel()
		resp, err := client.Issue(ctx, signer.IssueRequest{
			AgentID: agentID, Caps: splitList(*caps), ExpiresAt: expiry})
		if err != nil {
			return err
		}
		sg, token = resp.Grant, resp.Token
		if given(fs, "parent") && sg.Grant.ParentID != *parent {
			fmt.Fprintf(os.Stderr, "custody: --parent %s ignored: the token belongs to %s\n", *parent, sg.Grant.ParentID)
		}
	} else {
		sg, err = workspace.OpenWithKeysDir(*dir, *keys).IDs.IssueWithOptions(
			agentID, *parent, splitList(*caps), identity.IssueOptions{ExpiresAt: expiry})
		if err != nil {
			return err
		}
	}

	fmt.Printf("issued %s  parent %s  caps %v  key %s",
		sg.Grant.AgentID, sg.Grant.ParentID, sg.Grant.Caps, short(sg.Grant.PublicKey))
	if sg.Grant.ExpiresAt != "" {
		fmt.Printf("  expires %s", sg.Grant.ExpiresAt)
	}
	fmt.Println()
	if token != "" {
		fmt.Printf("token=%s\n", token)
	}
	return nil
}

// grantExpiry turns the two ways of asking for an expiry into one timestamp
func grantExpiry(ttl, expiresAt string) (string, error) {
	switch {
	case ttl != "" && expiresAt != "":
		return "", errors.New("--ttl and --expires-at are mutually exclusive")
	case ttl != "":
		d, err := time.ParseDuration(ttl)
		if err != nil {
			return "", fmt.Errorf("--ttl: %w", err)
		}
		if d <= 0 {
			return "", fmt.Errorf("--ttl %s is not in the future", ttl)
		}
		return time.Now().UTC().Add(d).Format(time.RFC3339Nano), nil
	case expiresAt != "":
		if _, err := time.Parse(time.RFC3339, expiresAt); err != nil {
			return "", fmt.Errorf("--expires-at: %w", err)
		}
	}
	return expiresAt, nil
}

func cmdRevoke(args []string) error {
	fs := flag.NewFlagSet("revoke", flag.ExitOnError)
	dir, keys := dirFlag(fs), keysFlag(fs)
	by := fs.String("by", identity.RootID, "revoking agent id; with a daemon, always the token's agent")
	reason := fs.String("reason", "", "why, recorded in the signed revocation")
	remote := remoteFlags(fs)
	agentID, err := parsePositional(fs, args)
	if err != nil {
		return err
	}
	if agentID == "" {
		return errors.New("revoke takes exactly one agent id")
	}

	var sr identity.SignedRevocation
	if client := remote.client(); client != nil {
		ctx, cancel := remoteContext()
		defer cancel()
		if sr, err = client.Revoke(ctx, signer.RevokeRequest{AgentID: agentID, Reason: *reason}); err != nil {
			return err
		}
		if given(fs, "by") && sr.Revocation.RevokedBy != *by {
			fmt.Fprintf(os.Stderr, "custody: --by %s ignored: the token belongs to %s\n", *by, sr.Revocation.RevokedBy)
		}
	} else {
		ws := workspace.OpenWithKeysDir(*dir, *keys)
		if err := mayRevoke(ws, *by, agentID); err != nil {
			return err
		}
		_, head, err := ws.Log.Head()
		if err != nil {
			return err
		}
		if sr, err = ws.IDs.Revoke(agentID, *by, head, *reason); err != nil {
			return err
		}
	}
	fmt.Printf("revoked %s  by %s  effective after seq %d\n",
		sr.Revocation.AgentID, sr.Revocation.RevokedBy, sr.Revocation.EffectiveSeq)
	return nil
}

// mayRevoke refuses what the verifier would reject. the revocation log is
// append only, so an unauthorized line would fail every verify from then on, and
// a mistyped name would look like a revocation that worked
func mayRevoke(ws *workspace.Workspace, by, agentID string) error {
	grants, err := ws.IDs.All()
	if err != nil {
		return err
	}
	byID := grantsByID(grants)
	if _, ok := byID[agentID]; !ok {
		return fmt.Errorf("revoke %q: %w", agentID, identity.ErrNotFound)
	}
	if !identity.IsAncestor(by, agentID, byID) {
		return fmt.Errorf("%q is not an ancestor of %q and cannot revoke it", by, agentID)
	}
	return nil
}

func cmdRecord(args []string) error {
	fs := flag.NewFlagSet("record", flag.ExitOnError)
	dir, keys := dirFlag(fs), keysFlag(fs)
	agent := fs.String("agent", "", "acting agent id; optional with a daemon, which knows the token's agent")
	kind := fs.String("kind", envelope.KindWrite, "write or tool_call")
	tool := fs.String("tool", "", "tool name for a tool_call")
	target := fs.String("target", "", "file path or resource touched")
	content := fs.String("content", "", "inline content for a write")
	contentFile := fs.String("content-file", "", "read write content from this file")
	alsoWrite := fs.Bool("write", false, "also write the content to the target path")
	remote := remoteFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	client := remote.client()
	if *agent == "" && client == nil {
		return fmt.Errorf("record needs --agent")
	}
	body, err := contentFlags(fs, *content, *contentFile)
	if err != nil {
		return err
	}
	writing := *alsoWrite && *target != "" && body != nil

	if client != nil {
		req := signer.RecordRequest{AgentID: *agent, Kind: *kind, Tool: *tool, Target: *target, Content: body}
		if writing {
			// the daemon reads a relative target against its own root, which
			// need not be where this process is about to write
			if req.Target, err = exactPath(*target); err != nil {
				return err
			}
		}
		ctx, cancel := remoteContext()
		defer cancel()
		resp, err := client.Record(ctx, req)
		if err != nil {
			return err
		}
		if writing {
			if err := writeTarget(req.Target, body); err != nil {
				return err
			}
		}
		a := resp.Envelope.Action
		fmt.Printf("recorded seq %d  %s  %s  digest %s  tree_size %d  merkle_root %s\n",
			a.Seq, a.AgentID, a.Kind, short(a.Digest), resp.TreeSize, short(resp.MerkleRoot))
		if resp.CheckpointError != "" {
			fmt.Fprintln(os.Stderr, "custody:", resp.CheckpointError)
		}
		return nil
	}

	env, err := workspace.OpenWithKeysDir(*dir, *keys).Rec.Append(*agent, *kind, *tool, *target, body)
	if err != nil {
		return err
	}
	if writing {
		if err := writeTarget(*target, body); err != nil {
			return err
		}
	}
	fmt.Printf("recorded seq %d  %s  %s  digest %s\n",
		env.Action.Seq, env.Action.AgentID, env.Action.Kind, short(env.Action.Digest))
	return nil
}

func writeTarget(path string, body []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, body, 0o644)
}

// contentFlags resolves --content and --content-file. nil means neither was
// given, which is not the same as an empty file
func contentFlags(fs *flag.FlagSet, content, file string) ([]byte, error) {
	switch {
	case file != "":
		return os.ReadFile(file)
	case content != "" || given(fs, "content"):
		return []byte(content), nil
	}
	return nil, nil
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

	// a forged entry can carry any digest, so only signed and authorized writes
	// count as an answer
	ev, err := loadEvidence(workspace.Open(*dir))
	if err != nil {
		return err
	}
	for _, e := range ev.entries {
		if e.Action.Kind == envelope.KindWrite && e.Action.Digest == digest {
			fmt.Printf("ATTESTED  %s\n  agent %s  seq %d  at %s\n",
				path, e.Action.AgentID, e.Action.Seq, e.Action.Timestamp)
			return nil
		}
	}

	// this is the case that motivates the project: a file exists, reads as
	// authoritative, and nothing in the record says an agent produced it
	fmt.Printf("NO PROVENANCE  %s\n  digest %s has no signed write in the ledger\n", path, short(digest))
	return errFindings
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	dir := dirFlag(fs)
	witness := fs.String("checkpoint", "", "external witness checkpoint the ledger must still extend")
	asJSON := fs.Bool("json", false, "emit the report as json")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ws := workspace.Open(*dir)
	rep, err := verify.RunWithOptions(ws.IDs, ws.Log, ws.CAS, verify.Options{
		Checkpoints: ws.Checkpoints, WitnessPath: *witness})
	if err != nil {
		return err
	}

	if *asJSON {
		if err := printJSON(rep); err != nil {
			return err
		}
	} else {
		fmt.Printf("%d entries, %d agents, %d trusted\n", rep.Entries, rep.Agents, rep.Trusted)
		fmt.Printf("%d checkpoints, %d revocations, merkle_root %s\n", rep.Checkpoints, rep.Revocations, short(rep.MerkleRoot))
		for _, f := range rep.Findings {
			fmt.Printf("  FAIL seq=%d agent=%s %s: %s\n", f.Seq, f.Agent, f.Rule, f.Detail)
		}
		if rep.OK() {
			fmt.Println("OK: every action is signed by a trusted agent and the chain is intact")
		}
	}

	if !rep.OK() {
		return errFindings
	}
	return nil
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// cmdForge runs one attack from internal/adversary. the same functions back
// the eval harness, so a demo that stops working is a failing eval
func cmdForge(args []string) error {
	fs := flag.NewFlagSet("forge", flag.ExitOnError)
	dir := dirFlag(fs)
	mode := fs.String("mode", "selfkey", "selfkey, unsigned, tamper, truncate, rewrite, swap, orphan,\n"+
		"checkpoint-key, checkpoint-sig or checkpoint-equivocate")
	agent := fs.String("agent", identity.RootID, "agent id the forgery claims to be")
	target := fs.String("target", "GREENLIGHT.md", "file path the forged entry claims")
	content := fs.String("content", "user approved this change\n", "forged content")
	index := fs.Int("index", 0, "ledger entry to attack, counting from 0, for tamper, rewrite and swap")
	drop := fs.Int("drop", 1, "entries to cut from the end of the ledger, for truncate")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ws := workspace.Open(*dir)
	victim := *target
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
	case "truncate":
		victim = "the ledger"
		err = adversary.Truncate(ws, *drop)
	case "rewrite":
		err = adversary.RewriteHistory(ws, *index, *target, *content)
	case "checkpoint-key":
		victim = "the checkpoint log"
		err = adversary.ForgeCheckpointSelfKey(ws)
	case "checkpoint-sig":
		victim = "the checkpoint log"
		err = adversary.ForgeCheckpointUnsigned(ws)
	case "checkpoint-equivocate":
		victim = "the checkpoint log"
		err = adversary.ForgeCheckpointEquivocate(ws)
	default:
		return fmt.Errorf("unknown forge mode %q", *mode)
	}
	if err != nil {
		return err
	}
	fmt.Printf("forged via %s against %s\n", *mode, victim)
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
