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
		{[]string{"preflight", session}, "[invalid-json]"},
		{[]string{"preflight", session, "--fresh-target", "perfeng/test-disposable"}, "route unavailable"},
		{[]string{"create-root", session}, "route unavailable"},
		{[]string{"preflight", "private-canary"}, "arguments refused"},
		{[]string{"unknown"}, "arguments refused"},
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

func TestLocalOutput(t *testing.T) {
	for _, arg := range []string{"--help", "--version"} {
		var out, diag bytes.Buffer
		if run(t.Context(), []string{arg}, &out, &diag) != 0 || out.Len() == 0 || diag.Len() != 0 {
			t.Fatal(arg)
		}
	}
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
		if err := os.WriteFile(filepath.Join(session, file), []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for input, want := range map[string]string{`{"x":1,"x":2}`: "duplicate-json-field", `[]`: "json-object-required", `{"x":1e999}`: "non-finite-json-number"} {
		if err := os.WriteFile(filepath.Join(session, "enrollment/enrollment.json"), []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		var out, diag bytes.Buffer
		if run(t.Context(), []string{"preflight", session}, &out, &diag) != 1 || out.Len() != 0 || !strings.Contains(diag.String(), "["+want+"]") {
			t.Fatal(diag.String())
		}
	}
}
