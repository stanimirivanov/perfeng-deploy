package layout

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestManifestBoundaries(t *testing.T) {
	type doc = map[string]any
	digest := "sha256:" + strings.Repeat("a", 64)
	for _, m := range [][]Member{nil, {{Digest: digest}}, {{Digest: "sha256:" + strings.Repeat("b", 64), MaxBytes: 1}}} {
		if _, err := Verify(t.Context(), nil, digest, m); err == nil {
			t.Fatal("invalid member declaration")
		}
	}
	for _, size := range []int64{0, 3} {
		sz := int64(1)
		if _, err := addMember([]Member{{Digest: digest, Size: &sz}}, Object{digest, size}, 2); err == nil {
			t.Fatal("conflicting member size")
		}
	}
	if _, _, err := readObject(&VerifiedMembers{}, "wrong", nil); err == nil {
		t.Fatal("bad locator")
	}
	two := json.Number("2")
	if CheckIndex(doc{}, nil) == nil || CheckIndex(doc{"schemaVersion": two, "manifests": []any{nil, nil}}, []Object{{digest, 1}, {digest, 1}}) == nil {
		t.Fatal("wrong index")
	}
	if _, err := ParseManifest(nil, "unknown", nil); err == nil {
		t.Fatal("unknown kind")
	}
	for k, v := range (doc{"schemaVersion": 2, "subject": nil, "artifactType": "other"}) {
		m := doc{"mediaType": manifestType, "schemaVersion": two}
		m[k] = v
		if _, err := ParseManifest(m, "argo", nil); err == nil {
			t.Fatal(k)
		}
	}
	for k, v := range (doc{"format": "unknown", "targetCapabilities": 42, "workload": 123, "enrollment": "a@" + digest}) {
		m := doc{"format": "perfeng.release.v2", "targetCapabilities": []any{"v1"}, "workload": "a@" + digest, "enrollment": "a@sha256:" + strings.Repeat("b", 64)}
		m[k] = v
		if _, _, err := ParseChildren(m, "a"); err == nil {
			t.Fatal(k)
		}
	}
	if stringsList([]any{""}) {
		t.Fatal("empty capability")
	}
}
