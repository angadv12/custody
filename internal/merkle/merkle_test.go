package merkle_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/angadv12/custody/internal/envelope"
	"github.com/angadv12/custody/internal/merkle"
)

func makeLeaves(n int) [][]byte {
	out := make([][]byte, n)
	for i := range out {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(i))
		h := sha256.Sum256(b[:])
		out[i] = h[:]
	}
	return out
}

func mustInclusion(t testing.TB, leaves [][]byte, i int) merkle.InclusionProof {
	t.Helper()
	p, err := merkle.BuildInclusionProof(leaves, i)
	if err != nil {
		t.Fatalf("inclusion %d of %d: %v", i, len(leaves), err)
	}
	return p
}

func mustConsistency(t testing.TB, leaves [][]byte, m int) merkle.ConsistencyProof {
	t.Helper()
	p, err := merkle.BuildConsistencyProof(leaves, m)
	if err != nil {
		t.Fatalf("consistency %d of %d: %v", m, len(leaves), err)
	}
	return p
}

// flipBit returns a copy of a hex string with one bit of the bytes flipped
func flipBit(t testing.TB, s string, bit int) string {
	t.Helper()
	raw, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	raw[bit/8] ^= 1 << (bit % 8)
	return hex.EncodeToString(raw)
}

func withHash(hashes []string, i int, h string) []string {
	out := append([]string(nil), hashes...)
	out[i] = h
	return out
}

func inclusionSizes() []int {
	var sizes []int
	for n := 1; n <= 33; n++ {
		sizes = append(sizes, n)
	}
	return append(sizes, 64, 100, 1000)
}

// the reference vectors shared by certificate transparency implementations.
// they are the only check here that does not depend on this package agreeing
// with itself
func TestRootMatchesReferenceVectors(t *testing.T) {
	var leaves [][]byte
	for _, s := range []string{"", "00", "10", "2021", "3031", "40414243",
		"5051525354555657", "606162636465666768696a6b6c6d6e6f"} {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		leaves = append(leaves, b)
	}
	want := []string{
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
		"fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
		"aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
		"d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
		"4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
		"76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
		"ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
		"5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
	}
	for n, w := range want {
		if got := merkle.RootHex(leaves[:n]); got != w {
			t.Errorf("size %d: got %s, want %s", n, got, w)
		}
	}
}

func TestDomainSeparation(t *testing.T) {
	leaf := sha256.Sum256([]byte("\x00data"))
	if !bytes.Equal(merkle.LeafHash([]byte("data")), leaf[:]) {
		t.Error("LeafHash is not SHA256(0x00 || data)")
	}
	l, r := merkle.LeafHash([]byte("l")), merkle.LeafHash([]byte("r"))
	node := sha256.Sum256(append(append([]byte{1}, l...), r...))
	if !bytes.Equal(merkle.NodeHash(l, r), node[:]) {
		t.Error("NodeHash is not SHA256(0x01 || left || right)")
	}
	if !bytes.Equal(merkle.Root([][]byte{[]byte("l"), []byte("r")}), node[:]) {
		t.Error("the root of two leaves is not their NodeHash")
	}
}

func TestInclusionEveryIndex(t *testing.T) {
	for _, n := range inclusionSizes() {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			leaves := makeLeaves(n)
			root := merkle.RootHex(leaves)
			for i := range leaves {
				if !merkle.VerifyInclusionProof(leaves[i], mustInclusion(t, leaves, i), root) {
					t.Fatalf("index %d does not verify", i)
				}
			}
		})
	}
}

func TestInclusionRejectsWrongLeafOrIndex(t *testing.T) {
	for n := 2; n <= 33; n++ {
		leaves := makeLeaves(n)
		root := merkle.RootHex(leaves)
		for i := range leaves {
			p := mustInclusion(t, leaves, i)
			for j := range leaves {
				if j == i {
					continue
				}
				if merkle.VerifyInclusionProof(leaves[j], p, root) {
					t.Fatalf("size %d: leaf %d verified at index %d", n, j, i)
				}
				swapped := p
				swapped.LeafIndex = j
				if merkle.VerifyInclusionProof(leaves[i], swapped, root) {
					t.Fatalf("size %d: leaf %d verified under index %d", n, i, j)
				}
			}
		}
	}
}

func TestInclusionRejectsEveryBitFlip(t *testing.T) {
	for _, n := range []int{2, 3, 7, 8, 13, 33, 100} {
		leaves := makeLeaves(n)
		root := merkle.RootHex(leaves)
		for _, i := range []int{0, n / 2, n - 1} {
			p := mustInclusion(t, leaves, i)
			for bit := 0; bit < 256; bit++ {
				if merkle.VerifyInclusionProof(leaves[i], p, flipBit(t, root, bit)) {
					t.Fatalf("size %d index %d: tampered root bit %d verified", n, i, bit)
				}
				for h := range p.Hashes {
					bad := p
					bad.Hashes = withHash(p.Hashes, h, flipBit(t, p.Hashes[h], bit))
					if merkle.VerifyInclusionProof(leaves[i], bad, root) {
						t.Fatalf("size %d index %d: hash %d bit %d verified", n, i, h, bit)
					}
				}
			}
		}
	}
}

func TestInclusionRejectsMalformedProofs(t *testing.T) {
	leaves := makeLeaves(13)
	root := merkle.RootHex(leaves)
	good := mustInclusion(t, leaves, 5)

	cases := map[string]func(p *merkle.InclusionProof){
		"negative index":  func(p *merkle.InclusionProof) { p.LeafIndex = -1 },
		"index past end":  func(p *merkle.InclusionProof) { p.LeafIndex = p.TreeSize },
		"zero size":       func(p *merkle.InclusionProof) { p.LeafIndex, p.TreeSize = 0, 0 },
		"negative size":   func(p *merkle.InclusionProof) { p.TreeSize = -13 },
		"no hashes":       func(p *merkle.InclusionProof) { p.Hashes = nil },
		"missing hash":    func(p *merkle.InclusionProof) { p.Hashes = p.Hashes[:len(p.Hashes)-1] },
		"extra hash":      func(p *merkle.InclusionProof) { p.Hashes = append(p.Hashes, p.Hashes[0]) },
		"short hash":      func(p *merkle.InclusionProof) { p.Hashes[0] = p.Hashes[0][:62] },
		"not hex":         func(p *merkle.InclusionProof) { p.Hashes[0] = "zz" + p.Hashes[0][2:] },
		"reordered":       func(p *merkle.InclusionProof) { p.Hashes[0], p.Hashes[1] = p.Hashes[1], p.Hashes[0] },
		"deeper tree":     func(p *merkle.InclusionProof) { p.TreeSize = 100 },
		"shallower tree":  func(p *merkle.InclusionProof) { p.TreeSize = 6 },
		"huge tree claim": func(p *merkle.InclusionProof) { p.TreeSize = int(^uint(0) >> 1) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			p := good
			p.Hashes = append([]string(nil), good.Hashes...)
			mutate(&p)
			if merkle.VerifyInclusionProof(leaves[5], p, root) {
				t.Fatal("malformed proof verified")
			}
		})
	}
	for _, r := range []string{"", "00", root + "00", "zz" + root[2:]} {
		if merkle.VerifyInclusionProof(leaves[5], good, r) {
			t.Errorf("malformed root %q verified", r)
		}
	}
}

// without a leaf prefix, the concatenated children of an interior node are
// themselves a valid leaf, one level up. this is the attack rfc 6962 domain
// separation exists to stop
func TestSecondPreimageIsRejected(t *testing.T) {
	leaves := makeLeaves(4)
	root := merkle.RootHex(leaves)
	l0, l1 := merkle.LeafHash(leaves[0]), merkle.LeafHash(leaves[1])
	node := merkle.NodeHash(l0, l1)
	right := hex.EncodeToString(merkle.NodeHash(merkle.LeafHash(leaves[2]), merkle.LeafHash(leaves[3])))
	proof := merkle.InclusionProof{LeafIndex: 0, TreeSize: 2, Hashes: []string{right}}

	// the shortened path is right: from the node itself it does reach the root
	rightRaw, err := hex.DecodeString(right)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(merkle.NodeHash(node, rightRaw)) != root {
		t.Fatal("attack is set up wrong, so rejecting it proves nothing")
	}

	concat := append(append([]byte(nil), l0...), l1...)
	for name, fake := range map[string][]byte{
		"node hash":              node,
		"children":               concat,
		"children behind prefix": append([]byte{1}, concat...),
	} {
		if merkle.VerifyInclusionProof(fake, proof, root) {
			t.Errorf("interior node accepted as a leaf: %s", name)
		}
	}
	if merkle.RootHex([][]byte{node, rightRaw}) == root {
		t.Error("a tree of interior nodes has the same root as the real tree")
	}
}

func TestTruncatedTreeChangesRootAndProofs(t *testing.T) {
	leaves := makeLeaves(33)
	full := merkle.RootHex(leaves)
	for n := 0; n < len(leaves); n++ {
		short := merkle.RootHex(leaves[:n])
		if short == full {
			t.Fatalf("truncating to %d leaves kept the root", n)
		}
		if merkle.VerifyInclusionProof(leaves[32], mustInclusion(t, leaves, 32), short) {
			t.Fatalf("dropped leaf still verifies against a tree of %d", n)
		}
	}
}

func TestConsistencyEveryPair(t *testing.T) {
	leaves := makeLeaves(33)
	for n := 0; n <= 33; n++ {
		second := merkle.RootHex(leaves[:n])
		for m := 0; m <= n; m++ {
			p := mustConsistency(t, leaves[:n], m)
			if !merkle.VerifyConsistencyProof(m, n, merkle.RootHex(leaves[:m]), second, p) {
				t.Fatalf("%d -> %d does not verify", m, n)
			}
		}
	}
}

func TestConsistencyLargeTrees(t *testing.T) {
	leaves := makeLeaves(1000)
	root := merkle.RootHex(leaves)
	for _, m := range []int{1, 64, 100, 511, 512, 513, 999, 1000} {
		p := mustConsistency(t, leaves, m)
		if !merkle.VerifyConsistencyProof(m, 1000, merkle.RootHex(leaves[:m]), root, p) {
			t.Errorf("%d -> 1000 does not verify", m)
		}
	}
}

// a history rewritten before the first checkpoint, then extended, must not be
// provable whichever entry was changed
func TestConsistencyRejectsRewrittenHistory(t *testing.T) {
	leaves := makeLeaves(33)
	for m := 1; m < 33; m++ {
		first := merkle.RootHex(leaves[:m])
		for i := 0; i < m; i++ {
			forked := append([][]byte(nil), leaves...)
			forked[i] = []byte("rewritten")
			p := mustConsistency(t, forked, m)
			if merkle.VerifyConsistencyProof(m, 33, first, merkle.RootHex(forked), p) {
				t.Fatalf("rewrite of leaf %d before size %d verified", i, m)
			}
		}
	}
}

func TestConsistencyRejectsEveryBitFlip(t *testing.T) {
	leaves := makeLeaves(33)
	for _, n := range []int{8, 13, 33} {
		second := merkle.RootHex(leaves[:n])
		for m := 1; m < n; m++ {
			first := merkle.RootHex(leaves[:m])
			p := mustConsistency(t, leaves[:n], m)
			for bit := 0; bit < 256; bit += 5 {
				if merkle.VerifyConsistencyProof(m, n, flipBit(t, first, bit), second, p) ||
					merkle.VerifyConsistencyProof(m, n, first, flipBit(t, second, bit), p) {
					t.Fatalf("%d -> %d: tampered root bit %d verified", m, n, bit)
				}
				for h := range p.Hashes {
					bad := p
					bad.Hashes = withHash(p.Hashes, h, flipBit(t, p.Hashes[h], bit))
					if merkle.VerifyConsistencyProof(m, n, first, second, bad) {
						t.Fatalf("%d -> %d: hash %d bit %d verified", m, n, h, bit)
					}
				}
			}
		}
	}
}

func TestConsistencyRejectsBadShapes(t *testing.T) {
	leaves := makeLeaves(13)
	root := func(n int) string { return merkle.RootHex(leaves[:n]) }
	extra := root(3)
	proof := func(m, n int, hashes ...string) merkle.ConsistencyProof {
		return merkle.ConsistencyProof{FirstSize: m, SecondSize: n, Hashes: hashes}
	}
	six, eight := mustConsistency(t, leaves, 6), mustConsistency(t, leaves, 8)

	cases := []struct {
		name          string
		m, n          int
		first, second string
		p             merkle.ConsistencyProof
	}{
		{"shrinking", 13, 6, root(13), root(6), proof(13, 6)},
		{"negative first", -1, 13, root(0), root(13), proof(-1, 13)},
		{"both negative", -2, -2, root(0), root(0), proof(-2, -2)},
		{"empty with a wrong first root", 0, 13, root(1), root(13), proof(0, 13)},
		{"empty with spare hashes", 0, 13, root(0), root(13), proof(0, 13, extra)},
		{"empty with malformed second root", 0, 13, root(0), "nope", proof(0, 13)},
		{"both empty with a wrong root", 0, 0, root(1), root(1), proof(0, 0)},
		{"equal sizes, different roots", 6, 6, root(6), root(7), proof(6, 6)},
		{"equal sizes with spare hashes", 6, 6, root(6), root(6), proof(6, 6, extra)},
		{"no hashes, odd size", 6, 13, root(6), root(13), proof(6, 13)},
		{"no hashes, power of two", 8, 13, root(8), root(13), proof(8, 13)},
		{"missing hash", 6, 13, root(6), root(13), proof(6, 13, six.Hashes[:len(six.Hashes)-1]...)},
		{"extra hash", 8, 13, root(8), root(13), proof(8, 13, append(append([]string(nil), eight.Hashes...), extra)...)},
		{"proof names another first size", 6, 13, root(6), root(13), proof(5, 13, six.Hashes...)},
		{"proof names another second size", 6, 13, root(6), root(13), proof(6, 12, six.Hashes...)},
		{"caller expects another size", 5, 13, root(5), root(13), six},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if merkle.VerifyConsistencyProof(c.m, c.n, c.first, c.second, c.p) {
				t.Fatal("bad proof verified")
			}
		})
	}
}

func TestBuildRejectsOutOfRange(t *testing.T) {
	leaves := makeLeaves(5)
	for _, i := range []int{-1, 5, 6} {
		if _, err := merkle.BuildInclusionProof(leaves, i); !errors.Is(err, merkle.ErrOutOfRange) {
			t.Errorf("inclusion index %d: got %v", i, err)
		}
	}
	if _, err := merkle.BuildInclusionProof(nil, 0); !errors.Is(err, merkle.ErrOutOfRange) {
		t.Errorf("inclusion in an empty tree: got %v", err)
	}
	for _, m := range []int{-1, 6} {
		if _, err := merkle.BuildConsistencyProof(leaves, m); !errors.Is(err, merkle.ErrOutOfRange) {
			t.Errorf("consistency size %d: got %v", m, err)
		}
	}
}

func TestEnvelopeLeafIsDecodedHash(t *testing.T) {
	entries := []envelope.Envelope{
		{Action: envelope.Action{Seq: 1, Target: "a"}},
		{Action: envelope.Action{Seq: 2, Target: "b"}},
	}
	for i, e := range entries {
		leaf := merkle.EnvelopeLeaf(e)
		if len(leaf) != sha256.Size || hex.EncodeToString(leaf) != e.Hash() {
			t.Errorf("entry %d: leaf %x is not the decoded entry hash", i, leaf)
		}
	}
	want := merkle.RootHex([][]byte{merkle.EnvelopeLeaf(entries[0]), merkle.EnvelopeLeaf(entries[1])})
	if got := merkle.RootFromEnvelopes(entries); got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestEmptyPathEncodesAsArray(t *testing.T) {
	raw, err := json.Marshal(mustInclusion(t, makeLeaves(1), 0))
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"leaf_index":0,"tree_size":1,"hashes":[]}`; string(raw) != want {
		t.Errorf("got %s, want %s", raw, want)
	}
}

func benchRoot(b *testing.B, n int) {
	leaves := makeLeaves(n)
	b.ReportAllocs()
	for b.Loop() {
		merkle.Root(leaves)
	}
}

func BenchmarkMerkleRoot100(b *testing.B)   { benchRoot(b, 100) }
func BenchmarkMerkleRoot1000(b *testing.B)  { benchRoot(b, 1000) }
func BenchmarkMerkleRoot10000(b *testing.B) { benchRoot(b, 10000) }

func benchInclusionVerify(b *testing.B, n int) {
	leaves := makeLeaves(n)
	root := merkle.RootHex(leaves)
	i := n / 3
	p := mustInclusion(b, leaves, i)
	b.ReportAllocs()
	for b.Loop() {
		if !merkle.VerifyInclusionProof(leaves[i], p, root) {
			b.Fatal("does not verify")
		}
	}
}

func BenchmarkInclusionProofVerify1000(b *testing.B)  { benchInclusionVerify(b, 1000) }
func BenchmarkInclusionProofVerify10000(b *testing.B) { benchInclusionVerify(b, 10000) }

func BenchmarkConsistencyProofVerify10000(b *testing.B) {
	const m, n = 3333, 10000
	leaves := makeLeaves(n)
	first, second := merkle.RootHex(leaves[:m]), merkle.RootHex(leaves)
	p := mustConsistency(b, leaves, m)
	b.ReportAllocs()
	for b.Loop() {
		if !merkle.VerifyConsistencyProof(m, n, first, second, p) {
			b.Fatal("does not verify")
		}
	}
}
