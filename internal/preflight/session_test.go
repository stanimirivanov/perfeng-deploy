package preflight_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stanimirivanov/perfeng-deploy/internal/preflight"
)

func TestPrivateSession(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	root, err := preflight.OpenSession(path)
	if err != nil {
		t.Fatal(err)
	}
	root.Close()
	if err := os.Chmod(path, 0755); err != nil {
		t.Fatal(err)
	}
	if root, err := preflight.OpenSession(path); err == nil || root != nil {
		t.Fatal("accepted non-private session")
	}
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"/", "/."} {
		if root, err := preflight.OpenSession(link + suffix); err == nil || root != nil {
			t.Errorf("accepted session link with suffix %s", suffix)
		}
	}
	if root, err := preflight.OpenSession(link); err == nil || root != nil {
		t.Fatal("accepted session symlink")
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(path, "anonymous")); err != nil {
		t.Fatal(err)
	}
	if root, err := preflight.OpenSession(path); err == nil || root != nil {
		t.Fatal("accepted retained acquisition symlink")
	}
}
