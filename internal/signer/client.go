package signer

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"

	"github.com/angadv12/custody/internal/checkpoint"
	"github.com/angadv12/custody/internal/identity"
	"github.com/angadv12/custody/internal/policy"
)

// Client speaks to a signing daemon as the agent its token names. it is safe
// for concurrent use
type Client struct {
	socketPath string
	token      string
	http       *http.Client
}

// NewClient returns a client for the daemon at socketPath. it does not connect
// until the first call. no timeout is set, so bound calls with their context
func NewClient(socketPath, token string) *Client {
	return &Client{
		socketPath: socketPath,
		token:      token,
		http: &http.Client{Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socketPath)
			},
			// the default of two makes concurrent callers redial constantly
			MaxIdleConnsPerHost: 64,
		}},
	}
}

// APIError is a request the daemon refused. Code is one of the Code constants
// and is stable; Message is for people
type APIError struct {
	StatusCode int                `json:"-"`
	Code       string             `json:"code"`
	Message    string             `json:"error"`
	Violations []policy.Violation `json:"violations,omitempty"`
}

func (e *APIError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "signer: %s (%d %s)", e.Message, e.StatusCode, e.Code)
	for _, v := range e.Violations {
		fmt.Fprintf(&b, "; %s: %s", v.Rule, v.Detail)
	}
	return b.String()
}

// Health reports the daemon's view of the workspace. it needs no token
func (c *Client) Health(ctx context.Context) (HealthResponse, error) {
	var out HealthResponse
	return out, c.do(ctx, http.MethodGet, "/v1/health", nil, &out)
}

// Record asks the daemon to check, sign and append one action. a denial is an
// *APIError
func (c *Client) Record(ctx context.Context, req RecordRequest) (RecordResponse, error) {
	var out RecordResponse
	return out, c.do(ctx, http.MethodPost, "/v1/record", req, &out)
}

// Issue delegates to a new agent and returns its grant and bearer token
func (c *Client) Issue(ctx context.Context, req IssueRequest) (IssueResponse, error) {
	var out IssueResponse
	return out, c.do(ctx, http.MethodPost, "/v1/issue", req, &out)
}

// Revoke withdraws a descendant's authority from the next entry on
func (c *Client) Revoke(ctx context.Context, req RevokeRequest) (identity.SignedRevocation, error) {
	var out RevokeResponse
	err := c.do(ctx, http.MethodPost, "/v1/revoke", req, &out)
	return out.Revocation, err
}

// Checkpoint signs the current ledger. only the supervisor may
func (c *Client) Checkpoint(ctx context.Context) (checkpoint.SignedCheckpoint, error) {
	var out CheckpointResponse
	err := c.do(ctx, http.MethodPost, "/v1/checkpoint", struct{}{}, &out)
	return out.Checkpoint, err
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	// the host is never resolved; the transport always dials the socket
	req, err := http.NewRequestWithContext(ctx, method, "http://custody"+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("signer: daemon at %s: %w", c.socketPath, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("signer: reading response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		e := &APIError{}
		if json.Unmarshal(raw, e) != nil || e.Code == "" {
			e = &APIError{Code: CodeInternal, Message: "unexpected response: " + resp.Status}
		}
		e.StatusCode = resp.StatusCode
		return e
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("signer: decoding response: %w", err)
	}
	return nil
}
