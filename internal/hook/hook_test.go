package hook_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/angadv12/custody/internal/hook"
)

func decode(t *testing.T, payload string) hook.PreToolUse {
	t.Helper()
	p, err := hook.Decode(strings.NewReader(payload))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	return p
}

// call builds a payload with the tool input encoded, so paths need no escaping
func call(t *testing.T, event, tool, cwd string, input map[string]any) hook.PreToolUse {
	t.Helper()
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	return hook.PreToolUse{EventName: event, ToolName: tool, CWD: cwd, ToolInput: raw}
}

func TestDecodeWritePayload(t *testing.T) {
	p := decode(t, `{"session_id":"s","cwd":"/w","hook_event_name":"PreToolUse","tool_name":"Write",
		"tool_input":{"file_path":"/w/a.md","content":"hi"},"unknown":1}`)
	if p.SessionID != "s" || p.CWD != "/w" || p.Target() != "/w/a.md" || p.IsPostToolUse() {
		t.Fatalf("decoded %+v", p)
	}
	if body, ok := p.Content(); !ok || string(body) != "hi" {
		t.Fatalf("content %q %v", body, ok)
	}
}

func TestCommand(t *testing.T) {
	for _, tc := range []struct{ name, payload, want string }{
		{"bash", `{"tool_name":"Bash","tool_input":{"command":"ls -la"}}`, "ls -la"},
		{"other tool", `{"tool_name":"Editor","tool_input":{"command":"create"}}`, ""},
		{"wrong type", `{"tool_name":"Bash","tool_input":{"command":7}}`, ""},
		{"no input", `{"tool_name":"Bash"}`, ""},
	} {
		if got := decode(t, tc.payload).Command(); got != tc.want {
			t.Errorf("%s: got %q want %q", tc.name, got, tc.want)
		}
	}
}

func TestEditContent(t *testing.T) {
	for _, tc := range []struct {
		name, payload, want string
		ok                  bool
	}{
		{"edit", `{"tool_name":"Edit","tool_input":{"old_string":"a","new_string":"b"}}`, "b", true},
		{"edit deletes text", `{"tool_name":"Edit","tool_input":{"old_string":"a","new_string":""}}`, "", true},
		{"multiedit", `{"tool_name":"MultiEdit","tool_input":{"edits":[{"new_string":"a"},{"new_string":"b"}]}}`, "a\nb", true},
		{"notebook", `{"tool_name":"NotebookEdit","tool_input":{"new_source":"x = 1"}}`, "x = 1", true},
		{"notebook delete", `{"tool_name":"NotebookEdit","tool_input":{"edit_mode":"delete"}}`, "", false},
		{"write", `{"tool_name":"Write","tool_input":{"content":"b"}}`, "", false},
		{"no input", `{"tool_name":"Edit"}`, "", false},
	} {
		got, ok := decode(t, tc.payload).EditContent()
		if string(got) != tc.want || ok != tc.ok {
			t.Errorf("%s: got %q,%v want %q,%v", tc.name, got, ok, tc.want, tc.ok)
		}
	}
}

func TestResolveContent(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "a.go")
	if err := os.WriteFile(file, []byte("whole file"), 0o600); err != nil {
		t.Fatal(err)
	}
	edit := map[string]any{"file_path": file, "new_string": "frag"}

	for _, tc := range []struct {
		name string
		p    hook.PreToolUse
		disk bool
		want string
		ok   bool
	}{
		{"post edit reads the whole file", call(t, "PostToolUse", "Edit", dir, edit), true, "whole file", true},
		{"relative target uses cwd", call(t, "PostToolUse", "Edit", dir,
			map[string]any{"file_path": "a.go", "new_string": "frag"}), true, "whole file", true},
		{"post without disk", call(t, "PostToolUse", "Edit", dir, edit), false, "frag", true},
		{"pre never reads disk", call(t, "PreToolUse", "Edit", dir, edit), true, "frag", true},
		{"missing file falls back", call(t, "PostToolUse", "Write", dir,
			map[string]any{"file_path": "gone", "content": "body"}), true, "body", true},
		{"directory falls back", call(t, "PostToolUse", "Write", dir,
			map[string]any{"file_path": dir, "content": "body"}), true, "body", true},
		{"notebook delete reads disk", call(t, "PostToolUse", "NotebookEdit", dir,
			map[string]any{"notebook_path": file, "edit_mode": "delete"}), true, "whole file", true},
		// signing what a Read returned would give an orphan file provenance
		{"read is not a write", call(t, "PostToolUse", "Read", dir,
			map[string]any{"file_path": file}), true, "", false},
		{"bash is not a write", call(t, "PostToolUse", "Bash", dir,
			map[string]any{"command": "ls"}), true, "", false},
	} {
		got, ok := tc.p.ResolveContent(tc.disk)
		if string(got) != tc.want || ok != tc.ok {
			t.Errorf("%s: got %q,%v want %q,%v", tc.name, got, ok, tc.want, tc.ok)
		}
	}
}

// the wire form is a contract with the host, so it is asserted byte for byte
func TestDecisionWireFormat(t *testing.T) {
	for _, tc := range []struct {
		name string
		d    hook.Decision
		want string
	}{
		{"allow", hook.Allow("r"), `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","permissionDecisionReason":"r"}}`},
		{"deny", hook.Deny("r"), `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"r"}}`},
		{"empty event is pre", hook.DenyWithEvent("", "r"), `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"r"}}`},
		{"post allow", hook.AllowWithEvent("PostToolUse", "r"), `{"hookSpecificOutput":{"hookEventName":"PostToolUse"}}`},
		{"post deny", hook.DenyWithEvent("PostToolUse", "r"), `{"decision":"block","reason":"r","hookSpecificOutput":{"hookEventName":"PostToolUse"}}`},
	} {
		got, err := json.Marshal(tc.d)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", tc.name, got, tc.want)
		}
	}
}
