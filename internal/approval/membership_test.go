package approval_test

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/stanimirivanov/perfeng-deploy/internal/approval"
)

// A six-object proof in the Git SHA-1 object format used by the retained V1 record.
// This builder uses the documented Git wire format, with one entry per directory.
func proof(t *testing.T, project, digest string, record []byte) (string, [][]byte) {
	t.Helper()
	object := func(kind string, bytes []byte) []byte {
		h := sha1.New()
		fmt.Fprintf(h, "%s %d\x00", kind, len(bytes))
		h.Write(bytes)
		return h.Sum(nil)
	}
	leaf := object("blob", record)
	names := []string{digest[7:] + ".dsse.json", "sha256", "approvals", project, "projects"}
	var reverse [][]byte
	for i, name := range names {
		mode := "40000"
		if i == 0 {
			mode = "100644"
		}
		tree := append([]byte(mode+" "+name+"\x00"), leaf...)
		reverse = append(reverse, tree)
		leaf = object("tree", tree)
	}
	commit := []byte("tree " + hex.EncodeToString(leaf) + "\nauthor Fixture <fixture@example.invalid> 0 +0000\ncommitter Fixture <fixture@example.invalid> 0 +0000\n\nfixture\n")
	objects := [][]byte{commit}
	for i := len(reverse) - 1; i >= 0; i-- {
		objects = append(objects, reverse[i])
	}
	return hex.EncodeToString(object("commit", commit)), objects
}

func TestRetainedMembership(t *testing.T) {
	const project = "perfeng-checkout-439"
	digest := "sha256:" + strings.Repeat("a", 64)
	record := []byte("selected approval bytes\n")
	commit, objects := proof(t, project, digest, record)
	if err := approval.ReplayMembership(commit, project, digest, objects, record); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, project, digest string
		objects               [][]byte
		record                []byte
	}{
		{"wrong project", "other", digest, objects, record},
		{"wrong digest", project, "sha256:" + strings.Repeat("b", 64), objects, record},
		{"swapped record", project, digest, objects, []byte("unrelated approval")},
		{"missing object", project, digest, objects[:5], record},
		{"extra object", project, digest, append(append([][]byte(nil), objects...), []byte("extra")), record},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := approval.ReplayMembership(commit, tc.project, tc.digest, tc.objects, tc.record); err == nil {
				t.Fatal("accepted incomplete or substituted proof")
			}
		})
	}
	for i := range objects {
		changed := append([][]byte(nil), objects...)
		changed[i] = append(append([]byte(nil), changed[i]...), 'x')
		if err := approval.ReplayMembership(commit, project, digest, changed, record); err == nil {
			t.Fatalf("accepted changed object %d", i)
		}
	}
}
