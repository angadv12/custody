// package hook adapts a host harness event into a custody action
//
// the shape below is the Claude Code PreToolUse payload. that contract is
// owned by the host and can change between releases, so parsing here is
// deliberately permissive: unknown fields are ignored and a missing field
// degrades the record rather than dropping it. re-check against the current
// hooks reference before relying on any field not listed here
package hook

import (
	"encoding/json"
	"io"
)

// PreToolUse is the subset of the payload custody consumes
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

// Decision is the response a PreToolUse hook returns to the host
type Decision struct {
	HookSpecificOutput *PreToolUseOutput `json:"hookSpecificOutput,omitempty"`
}

// PreToolUseOutput carries the permission verdict
type PreToolUseOutput struct {
	HookEventName            string `json:"hookEventName"`
	PermissionDecision       string `json:"permissionDecision"`
	PermissionDecisionReason string `json:"permissionDecisionReason,omitempty"`
}

// Allow builds an allow response
func Allow(reason string) Decision {
	return Decision{HookSpecificOutput: &PreToolUseOutput{
		HookEventName:            "PreToolUse",
		PermissionDecision:       "allow",
		PermissionDecisionReason: reason,
	}}
}

// Deny builds a deny response
func Deny(reason string) Decision {
	return Decision{HookSpecificOutput: &PreToolUseOutput{
		HookEventName:            "PreToolUse",
		PermissionDecision:       "deny",
		PermissionDecisionReason: reason,
	}}
}
