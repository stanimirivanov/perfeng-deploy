package provenance

import (
	"github.com/stanimirivanov/perfeng-deploy/internal/approval"
	"strings"
	"testing"
)

func TestBuildInputs(t *testing.T) {
	rev := strings.Repeat("a", 40)
	index := map[string]any{"deployRevision": rev, "applications": []any{map[string]any{}}, "target": map[string]any{}}
	if _, err := expectedPredicate(index, fixtureBuilder); err == nil {
		t.Fatal("missing revision")
	}
	index["applications"] = []any{map[string]any{"repository": source, "revision": strings.Repeat("b", 40)}}
	if _, err := expectedPredicate(index, fixtureBuilder); err != nil {
		t.Fatal(err)
	}
	for _, proof := range [][]byte{nil, []byte("{}")} {
		if Verify(t.Context(), nil, approval.Selection{}, nil, nil, proof) == nil {
			t.Fatal("malformed proof")
		}
	}
}
