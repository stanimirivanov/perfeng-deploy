package preflight_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stanimirivanov/perfeng-deploy/internal/preflight"
)

func TestHostRefusesUnapprovedTool(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	if err := preflight.CheckHost(t.Context()); err == nil {
		t.Fatal("accepted missing kubectl")
	}
	if err := os.WriteFile(filepath.Join(dir, "kubectl"), []byte("unapproved tool bytes"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := preflight.CheckHost(t.Context()); err == nil || !strings.Contains(err.Error(), "kubectl v1.35.0") {
		t.Fatalf("unexpected result: %v", err)
	}
}
