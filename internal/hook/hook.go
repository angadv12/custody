// package hook adapts a host harness event into a custody action
//
// the shape below is the Claude Code PreToolUse payload. that contract is
// owned by the host and can change between releases, so parsing here is
// deliberately permissive: unknown fields are ignored and a missing field
// degrades the record rather than dropping it. re-check against the current
// hooks reference before relying on any field not listed here
package hook

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
)

// hook event names this adapter answers
const (
	EventPreToolUse  = "PreToolUse"
	EventPostToolUse = "PostToolUse"
)

// PreToolUse is the subset of the payload custody consumes. PostToolUse sends
// the same fields plus the tool's result, so one type decodes both
type PreToolUse struct {
	SessionID string          `json:"session_id"`
	CWD       string          `json:"cwd"`
	EventName string          `json:"hook_event_name"`
	ToolName  string          `json:"tool_name"`
	ToolInput json.RawMessage `json:"tool_input"`
}

// Decode reads one payload from a stream
func Decode(r io.Reader) (PreToolUse, error) {
	var p PreToolUse
	err := json.NewDecoder(r).Decode(&p)
	return p, err
}

// targetFields are the tool input keys that name a file, in priority order.
// gating on a filename is exactly the weakness this project exists to fix, so
// this is used only to label the record, never to make a policy decision
var targetFields = []string{"file_path", "path", "notebook_path"}

// Target returns the file a tool is about to touch, or an empty string
func (p PreToolUse) Target() string {
	if len(p.ToolInput) == 0 {
		return ""
	}
	var fields map[string]any
	if err := json.Unmarshal(p.ToolInput, &fields); err != nil {
		return ""
	}
	for _, k := range targetFields {
		if v, ok := fields[k].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

// Content returns the bytes a tool is about to write, and whether it is a write
func (p PreToolUse) Content() ([]byte, bool) {
	if len(p.ToolInput) == 0 {
		return nil, false
	}
	var fields map[string]any
	if err := json.Unmarshal(p.ToolInput, &fields); err != nil {
		return nil, false
	}
	if v, ok := fields["content"].(string); ok {
		return []byte(v), true
	}
	return nil, false
}

// Command returns the shell command of a Bash call, or an empty string. it is
// limited to Bash because other tools use the same key for unrelated verbs
func (p PreToolUse) Command() string {
	if p.ToolName != "Bash" {
		return ""
	}
	var in struct {
		Command string `json:"command"`
	}
	if err := json.Unmarshal(p.ToolInput, &in); err != nil {
		return ""
	}
	return in.Command
}

// EditContent returns the bytes a partial edit introduces, and whether the
// call is one. the result is a fragment, so it is what a policy should inspect
// and never what a digest of the file should cover. see ResolveContent
func (p PreToolUse) EditContent() ([]byte, bool) {
	var in struct {
		NewString *string `json:"new_string"`
		NewSource *string `json:"new_source"`
		Edits     []struct {
			NewString string `json:"new_string"`
		} `json:"edits"`
	}
	if err := json.Unmarshal(p.ToolInput, &in); err != nil {
		return nil, false
	}
	switch p.ToolName {
	case "Edit":
		if in.NewString != nil {
			return []byte(*in.NewString), true
		}
	case "MultiEdit":
		if len(in.Edits) > 0 {
			parts := make([][]byte, len(in.Edits))
			for i, e := range in.Edits {
				parts[i] = []byte(e.NewString)
			}
			return bytes.Join(parts, []byte("\n")), true
		}
	case "NotebookEdit":
		if in.NewSource != nil {
			return []byte(*in.NewSource), true
		}
	}
	return nil, false
}

// IsPostToolUse reports whether the tool has already run
func (p PreToolUse) IsPostToolUse() bool { return p.EventName == EventPostToolUse }

// ResolveContent returns the best available bytes for a call that writes a
// file, and whether it is one
//
// an Edit payload carries only the replacement text, and signing the digest of
// a fragment attests a file that never existed. once the tool has run the real
// file is on disk, so with readDisk set a PostToolUse call resolves to those
// bytes instead. a file that cannot be read falls back to the payload
//
// calls that do not write never resolve to disk content. reading a file is not
// producing it, and signing what a Read returned would launder an orphan
func (p PreToolUse) ResolveContent(readDisk bool) ([]byte, bool) {
	body, isWrite := p.Content()
	if !isWrite {
		body, isWrite = p.EditContent()
	}
	// a notebook cell deletion carries no source but still rewrites the file
	if !isWrite && p.ToolName != "NotebookEdit" {
		return nil, false
	}
	if readDisk && p.IsPostToolUse() {
		if disk, ok := p.readTarget(); ok {
			return disk, true
		}
	}
	return body, isWrite
}

// readTarget reads the target from disk, resolved against the session's cwd
func (p PreToolUse) readTarget() ([]byte, bool) {
	path := p.Target()
	if path == "" {
		return nil, false
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(p.CWD, path)
	}
	// opening a fifo would block the host, so only regular files are read
	if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
		return nil, false
	}
	b, err := os.ReadFile(path)
	return b, err == nil
}

// Decision is the response a hook returns to the host. PreToolUse carries its
// verdict in HookSpecificOutput; every later event uses the top level fields
type Decision struct {
	Decision           string            `json:"decision,omitempty"`
	Reason             string            `json:"reason,omitempty"`
	HookSpecificOutput *PreToolUseOutput `json:"hookSpecificOutput,omitempty"`
}

// PreToolUseOutput carries the permission verdict
type PreToolUseOutput struct {
	HookEventName            string `json:"hookEventName"`
	PermissionDecision       string `json:"permissionDecision,omitempty"`
	PermissionDecisionReason string `json:"permissionDecisionReason,omitempty"`
}

// Allow builds a PreToolUse allow response
func Allow(reason string) Decision { return AllowWithEvent(EventPreToolUse, reason) }

// Deny builds a PreToolUse deny response
func Deny(reason string) Decision { return DenyWithEvent(EventPreToolUse, reason) }

// AllowWithEvent builds the response that lets an event proceed. an empty
// event name means PreToolUse. only PreToolUse has an allow verdict to give:
// for later events the host reads the absence of a decision as success, so the
// reason has no field to travel in and is dropped
func AllowWithEvent(eventName, reason string) Decision {
	if isPre(eventName) {
		return permission("allow", reason)
	}
	return Decision{HookSpecificOutput: &PreToolUseOutput{HookEventName: eventName}}
}

// DenyWithEvent builds the response that rejects an event. an empty event name
// means PreToolUse. a PostToolUse call has already happened, so denying it
// undoes nothing: the host shows the reason to the model beside the result
func DenyWithEvent(eventName, reason string) Decision {
	if isPre(eventName) {
		return permission("deny", reason)
	}
	return Decision{
		Decision:           "block",
		Reason:             reason,
		HookSpecificOutput: &PreToolUseOutput{HookEventName: eventName},
	}
}

func isPre(eventName string) bool { return eventName == "" || eventName == EventPreToolUse }

func permission(verdict, reason string) Decision {
	return Decision{HookSpecificOutput: &PreToolUseOutput{
		HookEventName:            EventPreToolUse,
		PermissionDecision:       verdict,
		PermissionDecisionReason: reason,
	}}
}
