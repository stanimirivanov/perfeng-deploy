package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCandidateFailsClosed(t *testing.T) {
	session := t.TempDir()
	if err := os.Chmod(session, 0700); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"anonymous", "enrollment"} {
		if err := os.Mkdir(filepath.Join(session, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{"enrollment/enrollment.json", "enrollment/policy.dsse.json", "anonymous/approval.dsse.json", "anonymous/approval-membership.json", "anonymous/receipt.json"} {
		if err := os.WriteFile(filepath.Join(session, file), []byte("private-canary"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"preflight", session}, "verification incomplete"},
		{[]string{"preflight", session, "--fresh-target", "perfeng/test-disposable"}, "route unavailable"},
		{[]string{"create-root", session}, "route unavailable"},
		{[]string{"preflight", "private-canary"}, "arguments refused"},
	} {
		var stdout, stderr bytes.Buffer
		code := run(t.Context(), tc.args, &stdout, &stderr)
		if code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), tc.want) || strings.Contains(stderr.String(), "private-canary") {
			t.Fatalf("got %d %q %q", code, stdout.String(), stderr.String())
		}
	}
	for _, name := range []string{"anonymous", "enrollment"} {
		entries, err := os.ReadDir(filepath.Join(session, name))
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			raw, err := os.ReadFile(filepath.Join(session, name, entry.Name()))
			if err != nil || string(raw) != "private-canary" {
				t.Fatalf("candidate changed retained record %s: %v", entry.Name(), err)
			}
		}
	}
}
