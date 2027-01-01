package preflight

import (
	"github.com/stanimirivanov/perfeng-deploy/internal/approval"
	"os"
	"testing"
)

func TestWrongProjectOrLayout(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if _, err := Verify(t.Context(), root, approval.Selection{}); err == nil {
		t.Fatal("wrong project")
	}
	selected := approval.Selection{Project: "perfeng"}
	if _, err := Verify(t.Context(), root, selected); err == nil {
		t.Fatal("missing layout")
	}
	if err := os.MkdirAll(dir+"/anonymous/layout", 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(t.Context(), root, selected); err == nil {
		t.Fatal("missing descriptor")
	}
}
