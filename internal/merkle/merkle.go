// package merkle is the rfc 6962 merkle tree over ledger entries
//
// the hash chain proves nothing was edited, but checking it costs the whole
// ledger. a merkle root lets an auditor check one entry, or check that a newer
// ledger only appended to an older one, with a logarithmic number of hashes
//
// leaves and interior nodes are hashed under different prefixes. without that
// separation an attacker can present an interior node as if it were a leaf and
// prove the inclusion of an entry nobody ever recorded
package merkle

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"

	"github.com/angadv12/custody/internal/envelope"
)

const (
	leafPrefix = 0x00
	nodePrefix = 0x01
)

// ErrOutOfRange is returned when a proof is requested for an index or size the
// tree does not have
var ErrOutOfRange = errors.New("merkle: out of range")

type hash = [sha256.Size]byte

// InclusionProof is the audit path from one leaf to the root
//
// neither LeafIndex nor TreeSize is authenticated by the root hash alone: some
// paths have the same shape in trees of different sizes. a caller must compare
// TreeSize against a size it trusts, such as the one in a signed checkpoint
type InclusionProof struct {
	LeafIndex int      `json:"leaf_index"`
	TreeSize  int      `json:"tree_size"`
	Hashes    []string `json:"hashes"`
}

// ConsistencyProof shows that the first FirstSize leaves of a tree of
// SecondSize leaves are exactly the leaves of the earlier tree
type ConsistencyProof struct {
	FirstSize  int      `json:"first_size"`
	SecondSize int      `json:"second_size"`
	Hashes     []string `json:"hashes"`
}

// LeafHash is SHA256(0x00 || data)
func LeafHash(data []byte) []byte {
	h, _ := hashLeaf(nil, data)
	return h[:]
}

// NodeHash is SHA256(0x01 || left || right)
func NodeHash(left, right []byte) []byte {
	buf := make([]byte, 0, 1+len(left)+len(right))
	buf = append(buf, nodePrefix)
	buf = append(buf, left...)
	buf = append(buf, right...)
	h := sha256.Sum256(buf)
	return h[:]
}

// Root returns the root over raw leaf data; Root applies LeafHash itself, so
// callers pass the data and never a leaf hash. an empty tree is SHA256("")
func Root(leaves [][]byte) []byte {
	h := subtree(hashLeaves(leaves))
	return h[:]
}

// RootHex is Root, hex encoded
func RootHex(leaves [][]byte) string { return hex.EncodeToString(Root(leaves)) }

// EnvelopeLeaf returns the raw leaf data for one ledger entry: the 32 bytes
// behind the hex string e.Hash(), before the leaf prefix is applied
//
// everything that builds or checks a tree over the ledger must go through this
// function, because hashing the hex text instead gives a different root. the
// text is used only if Hash ever stops returning a hex sha-256
func EnvelopeLeaf(e envelope.Envelope) []byte {
	h := e.Hash()
	raw, err := hex.DecodeString(h)
	if err != nil || len(raw) != sha256.Size {
		return []byte(h)
	}
	return raw
}

// EnvelopeLeaves returns EnvelopeLeaf for every entry, in ledger order
func EnvelopeLeaves(entries []envelope.Envelope) [][]byte {
	out := make([][]byte, len(entries))
	for i, e := range entries {
		out[i] = EnvelopeLeaf(e)
	}
	return out
}

// RootFromEnvelopes returns the hex root over a ledger
func RootFromEnvelopes(entries []envelope.Envelope) string {
	return RootHex(EnvelopeLeaves(entries))
}

// BuildInclusionProof returns the audit path for the leaf at index
func BuildInclusionProof(leaves [][]byte, index int) (InclusionProof, error) {
	if index < 0 || index >= len(leaves) {
		return InclusionProof{}, fmt.Errorf("%w: index %d in a tree of %d", ErrOutOfRange, index, len(leaves))
	}
	return InclusionProof{
		LeafIndex: index,
		TreeSize:  len(leaves),
		Hashes:    encodeAll(auditPath(hashLeaves(leaves), index)),
	}, nil
}

// VerifyInclusionProof reports whether raw leaf data sits at proof.LeafIndex
// in the tree of proof.TreeSize leaves with the given root
func VerifyInclusionProof(leaf []byte, proof InclusionProof, rootHex string) bool {
	root, ok := decodeHash(rootHex)
	if !ok || proof.LeafIndex < 0 || proof.LeafIndex >= proof.TreeSize {
		return false
	}

	// fn walks the leaf's position up the tree and sn walks the last leaf's.
	// where they meet, the node is the right edge of an incomplete subtree and
	// skips the levels at which it has no sibling
	fn, sn := uint(proof.LeafIndex), uint(proof.TreeSize-1)
	r, _ := hashLeaf(nil, leaf)
	for _, s := range proof.Hashes {
		p, ok := decodeHash(s)
		if !ok || sn == 0 {
			return false
		}
		if fn&1 == 1 || fn == sn {
			r = hashNode(p, r)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			r = hashNode(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && r == root
}

// BuildConsistencyProof returns the proof that the tree over leaves extends
// the tree over leaves[:firstSize]. the proof is empty when firstSize is zero
// or the whole tree, where there is nothing to show
func BuildConsistencyProof(leaves [][]byte, firstSize int) (ConsistencyProof, error) {
	n := len(leaves)
	if firstSize < 0 || firstSize > n {
		return ConsistencyProof{}, fmt.Errorf("%w: first size %d in a tree of %d", ErrOutOfRange, firstSize, n)
	}
	var path []hash
	if firstSize > 0 && firstSize < n {
		path = subproof(hashLeaves(leaves), firstSize, true)
	}
	return ConsistencyProof{FirstSize: firstSize, SecondSize: n, Hashes: encodeAll(path)}, nil
}

// VerifyConsistencyProof reports whether the tree with secondRootHex only
// appended to the tree with firstRootHex. the sizes are the ones the caller
// trusts, and a proof that names different ones is rejected
//
// every tree extends the empty tree, so firstSize zero accepts any well formed
// second root as long as the first root really is the empty one
func VerifyConsistencyProof(firstSize, secondSize int, firstRootHex, secondRootHex string, proof ConsistencyProof) bool {
	if firstSize < 0 || firstSize > secondSize ||
		proof.FirstSize != firstSize || proof.SecondSize != secondSize {
		return false
	}
	first, ok1 := decodeHash(firstRootHex)
	second, ok2 := decodeHash(secondRootHex)
	if !ok1 || !ok2 {
		return false
	}
	if firstSize == 0 && first != sha256.Sum256(nil) {
		return false
	}
	if firstSize == secondSize {
		return len(proof.Hashes) == 0 && first == second
	}
	if firstSize == 0 {
		return len(proof.Hashes) == 0
	}

	path := make([]hash, 0, len(proof.Hashes)+1)
	// a power of two tree is a complete subtree of the later one, so the
	// builder leaves its root out and the verifier supplies the one it holds
	if firstSize&(firstSize-1) == 0 {
		path = append(path, first)
	}
	for _, s := range proof.Hashes {
		h, ok := decodeHash(s)
		if !ok {
			return false
		}
		path = append(path, h)
	}
	if len(path) == 0 {
		return false
	}

	fn, sn := uint(firstSize-1), uint(secondSize-1)
	for fn&1 == 1 {
		fn >>= 1
		sn >>= 1
	}
	// fr rebuilds the first root and sr the second from the same hashes
	fr, sr := path[0], path[0]
	for _, c := range path[1:] {
		if sn == 0 {
			return false
		}
		if fn&1 == 1 || fn == sn {
			fr = hashNode(c, fr)
			sr = hashNode(c, sr)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			sr = hashNode(sr, c)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && fr == first && sr == second
}

// split returns the largest power of two strictly less than n, for n > 1
func split(n int) int { return 1 << (bits.Len(uint(n-1)) - 1) }

func subtree(hs []hash) hash {
	switch len(hs) {
	case 0:
		return sha256.Sum256(nil)
	case 1:
		return hs[0]
	}
	k := split(len(hs))
	return hashNode(subtree(hs[:k]), subtree(hs[k:]))
}

// auditPath is PATH(m, D[n]) from rfc 6962 section 2.1.1, leaf to root
func auditPath(hs []hash, m int) []hash {
	if len(hs) <= 1 {
		return nil
	}
	k := split(len(hs))
	if m < k {
		return append(auditPath(hs[:k], m), subtree(hs[k:]))
	}
	return append(auditPath(hs[k:], m-k), subtree(hs[:k]))
}

// subproof is SUBPROOF(m, D[n], b) from rfc 6962 section 2.1.2. whole is true
// while hs still starts at the first leaf, meaning the verifier already holds
// the root of the first m leaves
func subproof(hs []hash, m int, whole bool) []hash {
	if m == len(hs) {
		if whole {
			return nil
		}
		return []hash{subtree(hs)}
	}
	k := split(len(hs))
	if m <= k {
		return append(subproof(hs[:k], m, whole), subtree(hs[k:]))
	}
	return append(subproof(hs[k:], m-k, false), subtree(hs[:k]))
}

// hashLeaf hashes one leaf using buf as scratch, and returns the scratch so a
// loop over many leaves does not allocate for each
func hashLeaf(buf, data []byte) (hash, []byte) {
	buf = append(buf[:0], leafPrefix)
	buf = append(buf, data...)
	return sha256.Sum256(buf), buf
}

func hashLeaves(leaves [][]byte) []hash {
	out := make([]hash, len(leaves))
	var buf []byte
	for i, l := range leaves {
		out[i], buf = hashLeaf(buf, l)
	}
	return out
}

func hashNode(l, r hash) hash {
	var buf [1 + 2*sha256.Size]byte
	buf[0] = nodePrefix
	copy(buf[1:], l[:])
	copy(buf[1+sha256.Size:], r[:])
	return sha256.Sum256(buf[:])
}

// encodeAll never returns nil, so an empty path is [] in json and not null
func encodeAll(hs []hash) []string {
	out := make([]string, len(hs))
	for i, h := range hs {
		out[i] = hex.EncodeToString(h[:])
	}
	return out
}

func decodeHash(s string) (hash, bool) {
	var h hash
	if len(s) != hex.EncodedLen(len(h)) {
		return h, false
	}
	_, err := hex.Decode(h[:], []byte(s))
	return h, err == nil
}
