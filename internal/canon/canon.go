// package canon produces deterministic byte encodings for signing
//
// signing over json is a known footgun: field order, unicode escaping and
// number formatting all vary between encoders, so two implementations can
// disagree about the bytes behind one logical value. every field written here
// is length prefixed, so no concatenation of values can be confused for a
// different set of values
package canon

import (
	"bytes"
	"encoding/binary"
	"sort"
)

// Writer accumulates a canonical encoding
type Writer struct {
	buf bytes.Buffer
}

// New returns an empty Writer
func New() *Writer { return &Writer{} }

// String appends a length prefixed string
func (w *Writer) String(s string) *Writer {
	w.frame([]byte(s))
	return w
}

// Uint64 appends a fixed width big endian integer
func (w *Writer) Uint64(v uint64) *Writer {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	w.frame(b[:])
	return w
}

// StringSet appends a sorted, deduplicated set; input order does not change
// the output, which is the semantics a capability set needs
func (w *Writer) StringSet(ss []string) *Writer {
	sorted := make([]string, len(ss))
	copy(sorted, ss)
	sort.Strings(sorted)

	uniq := make([]string, 0, len(sorted))
	for i, s := range sorted {
		if i > 0 && s == sorted[i-1] {
			continue
		}
		uniq = append(uniq, s)
	}

	w.Uint64(uint64(len(uniq)))
	for _, s := range uniq {
		w.String(s)
	}
	return w
}

// Bytes returns a copy of the accumulated encoding
func (w *Writer) Bytes() []byte {
	out := make([]byte, w.buf.Len())
	copy(out, w.buf.Bytes())
	return out
}

func (w *Writer) frame(b []byte) {
	var l [8]byte
	binary.BigEndian.PutUint64(l[:], uint64(len(b)))
	w.buf.Write(l[:])
	w.buf.Write(b)
}
