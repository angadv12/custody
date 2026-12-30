// package envelope defines the signed record of one agent action
//
// an envelope binds four things together: what happened, which agent key
// authorized it, the content digest of anything written, and the hash of the
// previous entry. that last field is what makes the ledger append only in
// practice rather than by convention
package envelope

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"

	"github.com/angadv12/custody/internal/canon"
)

// action kinds
const (
	KindToolCall = "tool_call"
	KindWrite    = "write"
)

// GenesisHash is the PrevHash of the first entry in a ledger
var GenesisHash = strings.Repeat("0", 64)

// Action is the claim being signed
type Action struct {
	Seq       uint64 `json:"seq"`
	AgentID   string `json:"agent_id"`
	Kind      string `json:"kind"`
	Tool      string `json:"tool"`
	Target    string `json:"target"`
	Digest    string `json:"digest"`
	PrevHash  string `json:"prev_hash"`
	Timestamp string `json:"timestamp"`
}

// CanonicalBytes returns the exact bytes an action signature covers
func (a Action) CanonicalBytes() []byte {
	return canon.New().
		String("custody.action.v1").
		Uint64(a.Seq).
		String(a.AgentID).
		String(a.Kind).
		String(a.Tool).
		String(a.Target).
		String(a.Digest).
		String(a.PrevHash).
		String(a.Timestamp).
		Bytes()
}

// RequiredCap maps an action onto the capability it needs and the path that
// capability must reach. an empty base means no capability is needed, and an
// empty target asks for the base without any path scope
//
// the full verifier and the proof bundle verifier both use this, so the two
// cannot disagree about what an action was allowed to do
func RequiredCap(a Action) (base, target string) {
	switch a.Kind {
	case KindWrite:
		return "fs.write", a.Target
	case KindToolCall:
		if a.Tool != "" {
			return "tool." + a.Tool, ""
		}
	}
	return "", ""
}

// Envelope is an action plus the signature of the acting agent
type Envelope struct {
	Action    Action `json:"action"`
	SignerKey string `json:"signer_key"`
	Signature string `json:"signature"`
}

// Hash is the chain link. it covers the action, the signer key and the
// signature, so editing any of the three breaks every entry after it
func (e Envelope) Hash() string {
	h := sha256.New()
	h.Write(e.Action.CanonicalBytes())
	h.Write(canon.New().
		String("custody.envelope.v1").
		String(e.SignerKey).
		String(e.Signature).
		Bytes())
	return hex.EncodeToString(h.Sum(nil))
}

// Sign produces a signed envelope for an action
func Sign(a Action, priv ed25519.PrivateKey) Envelope {
	pub, _ := priv.Public().(ed25519.PublicKey)
	return Envelope{
		Action:    a,
		SignerKey: base64.StdEncoding.EncodeToString(pub),
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, a.CanonicalBytes())),
	}
}

// VerifySignature checks the envelope signature against a public key
func (e Envelope) VerifySignature(pub ed25519.PublicKey) bool {
	sig, err := base64.StdEncoding.DecodeString(e.Signature)
	if err != nil {
		return false
	}
	return ed25519.Verify(pub, e.Action.CanonicalBytes(), sig)
}
