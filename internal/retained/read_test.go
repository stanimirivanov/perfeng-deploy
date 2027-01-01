package retained

import (
	"os"
	"testing"
)

func TestBoundedRecord(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/data", []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for _, tc := range []struct {
		name  string
		limit int64
		ok    bool
	}{{"data", 2, true}, {"data", 1, false}, {"missing", 4, false}} {
		raw, err := Read(t.Context(), root, tc.name, tc.limit)
		if (err == nil) != tc.ok || tc.ok && string(raw) != "{}" || !tc.ok && raw != nil {
			t.Fatal(tc.name, err)
		}
	}
}
