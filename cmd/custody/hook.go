package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/angadv12/custody/internal/envelope"
	"github.com/angadv12/custody/internal/hook"
	"github.com/angadv12/custody/internal/identity"
	"github.com/angadv12/custody/internal/policy"
	"github.com/angadv12/custody/internal/signer"
	"github.com/angadv12/custody/internal/workspace"
)

type hookOptions struct {
	dir, keysDir  string
	agent         string
	agentGiven    bool
	policyPath    string
	noGate        bool
	workspaceRoot string
	client        *signer.Client
}

// cmdHook answers one PreToolUse or PostToolUse event. before a tool runs it is
// judged by policy and recorded; after, what it left on disk is recorded
func cmdHook(args []string) error {
	fs := flag.NewFlagSet("hook", flag.ExitOnError)
	var o hookOptions
	dir, keys := dirFlag(fs), keysFlag(fs)
	agent := fs.String("agent", envOr("CUSTODY_AGENT", identity.RootID), "agent id this hook records as")
	policyPath := policyFlag(fs)
	noGate := fs.Bool("no-gate", false, "record without judging policy here; a daemon still applies its own")
	root := fs.String("workspace-root", "", "project directory targets are made relative to, default the session's cwd")
	remote := remoteFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	o = hookOptions{
		dir: *dir, keysDir: *keys,
		agent: *agent, agentGiven: given(fs, "agent") || os.Getenv("CUSTODY_AGENT") != "",
		policyPath: *policyPath, noGate: *noGate, workspaceRoot: *root,
		client: remote.client(),
	}

	payload, err := hook.Decode(os.Stdin)
	if err != nil {
		// the host lets a tool run when its hook merely fails, so an action
		// nobody could read has to be denied rather than reported
		return json.NewEncoder(os.Stdout).Encode(hook.Deny("custody could not read the hook payload: " + err.Error()))
	}
	switch payload.EventName {
	case "":
		payload.EventName = hook.EventPreToolUse
	case hook.EventPreToolUse, hook.EventPostToolUse:
	default:
		// a failed tool call has its own event. recording it as a write would
		// attest a file that was never written
		return fmt.Errorf("hook handles %s and %s, not %q", hook.EventPreToolUse, hook.EventPostToolUse, payload.EventName)
	}

	decision := hook.AllowWithEvent(payload.EventName, "recorded")
	if err := o.handle(payload); err != nil {
		decision = hook.DenyWithEvent(payload.EventName, err.Error())
	}
	return json.NewEncoder(os.Stdout).Encode(decision)
}

// handle judges and records one event. any error denies it: an action that could
// not be recorded must not go through unrecorded
func (o hookOptions) handle(p hook.PreToolUse) error {
	root := o.workspaceRoot
	if root == "" {
		root = p.CWD
	}
	writes := writesFile(p)
	target, err := workspaceTarget(p.Target(), p.CWD, root)
	if err != nil {
		if writes {
			return fmt.Errorf("custody cannot tell which file this writes: %w", err)
		}
		// nothing is scoped by the target of a read, so keep the name it gave
		target = p.Target()
	}

	kind := envelope.KindToolCall
	body, isWrite := p.ResolveContent(p.IsPostToolUse())
	if isWrite {
		kind = envelope.KindWrite
	}
	if isEdit(p) {
		if !p.IsPostToolUse() {
			// the payload holds only the replacement text. policy should see it,
			// but signing it as a write would attest a file that never existed
			kind = envelope.KindToolCall
		} else if err := readable(p); err != nil {
			return fmt.Errorf("custody could not read the edited file: %w", err)
		}
	}

	if !p.IsPostToolUse() && !o.noGate {
		engine, err := policyEngine(o.policyPath, root)
		if err != nil {
			return fmt.Errorf("custody could not load its policy: %w", err)
		}
		verdict := engine.Evaluate(policy.ActionInput{
			AgentID: o.agent, Kind: kind, Tool: p.ToolName,
			Target: target, Command: p.Command(), Content: body,
		})
		if !verdict.Allowed {
			return errors.New("custody policy denied this action: " + describeAll(verdict.Violations))
		}
	}

	if err := o.record(p, kind, target, body); err != nil {
		return fmt.Errorf("custody could not record this action: %w", err)
	}
	return nil
}

func (o hookOptions) record(p hook.PreToolUse, kind, target string, body []byte) error {
	if o.client == nil {
		_, err := workspace.OpenWithKeysDir(o.dir, o.keysDir).Rec.Append(o.agent, kind, p.ToolName, target, body)
		return err
	}

	req := signer.RecordRequest{Kind: kind, Tool: p.ToolName, Target: target, Command: p.Command(), Content: body}
	// the token already names the agent. sending the default would make every
	// agent but the supervisor look like an impersonator
	if o.agentGiven {
		req.AgentID = o.agent
	}
	// the session's cwd moves as the agent changes directory, and the daemon
	// knows where the workspace really starts, so let it do the subtraction
	if o.workspaceRoot == "" && target != "" && !filepath.IsAbs(target) {
		if abs, err := workspaceTarget(p.Target(), p.CWD, ""); err == nil {
			req.Target = abs
		}
	}
	ctx, cancel := remoteContext()
	defer cancel()
	resp, err := o.client.Record(ctx, req)
	if err == nil && resp.CheckpointError != "" {
		fmt.Fprintln(os.Stderr, "custody:", resp.CheckpointError)
	}
	return err
}

// isEdit reports whether a tool changes part of a file, so that its payload is
// not the file
func isEdit(p hook.PreToolUse) bool {
	switch p.ToolName {
	case "Edit", "MultiEdit", "NotebookEdit":
		return true
	}
	return false
}

func writesFile(p hook.PreToolUse) bool {
	_, ok := p.Content()
	return ok || isEdit(p) || p.ToolName == "Write"
}

// readable confirms that ResolveContent found the edited file. it falls back to
// the replacement text when it cannot, and does not say which it returned
func readable(p hook.PreToolUse) error {
	path := p.Target()
	if !filepath.IsAbs(path) {
		path = filepath.Join(p.CWD, path)
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	return f.Close()
}
