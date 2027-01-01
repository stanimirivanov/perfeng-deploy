package approval

import (
	"bytes"
	"testing"
)

func TestMalformedTrustPaths(t *testing.T) {
	if matchesObject("blob", "", make([]byte, recordLimit+1)) || fields(nil, "one") || fields(map[string]any{"two": true}, "one") || !allowed([]any{"other"}, "builder", false) {
		t.Fatal("incorrect record boundary")
	}
	entry := append([]byte("40000 x\x00"), make([]byte, 20)...)
	for _, tree := range [][]byte{{1}, append([]byte("x\x00"), make([]byte, 20)...), entry, bytes.Repeat(entry, 2)} {
		if _, err := treeChild(tree, "x", "100644"); err == nil {
			t.Fatal("invalid tree")
		}
	}
}
