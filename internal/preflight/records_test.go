package preflight_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stanimirivanov/perfeng-deploy/internal/preflight"
)

func TestReadRecordsRefusesIncompleteOrLinkedSession(t *testing.T) {
	path := t.TempDir()
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"anonymous", "enrollment"} {
		if err := os.Mkdir(filepath.Join(path, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"enrollment/enrollment.json", "enrollment/policy.dsse.json", "anonymous/approval.dsse.json", "anonymous/approval-membership.json", "anonymous/receipt.json"} {
		if err := os.WriteFile(filepath.Join(path, name), []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := preflight.OpenSession(path)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	records, err := preflight.ReadRecords(t.Context(), root)
	if err != nil || string(records.Receipt) != "anonymous/receipt.json" {
		t.Fatalf("record collection failed: %v", err)
	}
	pathReceipt := filepath.Join(path, "anonymous/receipt.json")
	if err := os.Remove(pathReceipt); err != nil {
		t.Fatal(err)
	}
	if _, err := preflight.ReadRecords(t.Context(), root); err == nil {
		t.Fatal("accepted missing receipt")
	}
	if err := os.Symlink(filepath.Join(path, "anonymous/approval.dsse.json"), pathReceipt); err != nil {
		t.Fatal(err)
	}
	records, err = preflight.ReadRecords(t.Context(), root)
	if err == nil || records.Enrollment != nil {
		t.Fatal("accepted link or returned partial set")
	}
}
