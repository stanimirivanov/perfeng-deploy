package layout_test

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stanimirivanov/perfeng-deploy/internal/layout"
)

func TestSelectedMembersAreReverified(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "blobs/sha256"), 0700); err != nil {
		t.Fatal(err)
	}
	put := func(data string) (string, string, int64) {
		t.Helper()
		hex := fmt.Sprintf("%x", sha256.Sum256([]byte(data)))
		path := filepath.Join(dir, "blobs/sha256", hex)
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		return "sha256:" + hex, path, int64(len(data))
	}
	selected, _, _ := put("selected descriptor")
	if err := os.WriteFile(filepath.Join(dir, "descriptor.json"), []byte("selected descriptor"), 0600); err != nil {
		t.Fatal(err)
	}
	member, memberPath, size := put("selected content")
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	entries := []layout.Member{{Digest: selected, MaxBytes: layout.MetadataLimit}, {Digest: member, Size: &size, MaxBytes: layout.LayerLimit}}
	verified, err := layout.Verify(ctx(t), root, selected, entries)
	if err != nil {
		t.Fatal(err)
	}
	defer verified.Close()
	if err := os.WriteFile(memberPath, []byte("different member"), 0600); err != nil {
		t.Fatal(err)
	}
	read, err := verified.Open(member)
	if err != nil {
		t.Fatal(err)
	}
	original, err := io.ReadAll(read)
	read.Close()
	if err != nil || string(original) != "selected content" {
		t.Fatalf("verified member changed: %q, %v", original, err)
	}
	if next, err := layout.Verify(ctx(t), root, selected, entries); err == nil || next != nil {
		t.Fatal("warm verification accepted a changed member")
	}
	if err := os.WriteFile(memberPath, []byte("selected content"), 0600); err != nil {
		t.Fatal(err)
	}
	restored, err := layout.Verify(ctx(t), root, selected, entries)
	if err != nil {
		t.Fatal(err)
	}
	restored.Close()
	if err := os.WriteFile(filepath.Join(dir, "descriptor.json"), []byte("substituted"), 0600); err != nil {
		t.Fatal(err)
	}
	if next, err := layout.Verify(ctx(t), root, selected, entries); err == nil || next != nil {
		t.Fatal("accepted substituted descriptor copy")
	}
}

func ctx(t *testing.T) context.Context { t.Helper(); return t.Context() }
