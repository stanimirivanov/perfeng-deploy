package cli_test

import (
	"strings"
	"testing"

	"github.com/stanimirivanov/perfeng-deploy/internal/cli"
)

func TestRetainedReleaseRoute(t *testing.T) {
	route, err := cli.Parse([]string{"preflight", "/home/operator/session"})
	if err != nil {
		t.Fatal(err)
	}
	if route.Operation != "retained-release" || route.Session != "/home/operator/session" || route.Effect != "read" {
		t.Fatalf("unexpected route: %+v", route)
	}
}

func TestRoutesDoNotOpenSession(t *testing.T) {
	const session = "/nonexistent/checkout"
	for _, tc := range []struct {
		args              []string
		operation, effect string
	}{
		{[]string{"acquire-approved", session, "sha256:" + strings.Repeat("a", 64), "--anonymous"}, "acquire-approved", "local-write"},
		{[]string{"preflight", session, "--stage=foundation"}, "stage-inputs", "read"},
		{[]string{"preflight", "--image-reader", session}, "image-reader", "read"},
		{[]string{"preflight", session, "--cold-worker"}, "cold-worker", "read"},
		{[]string{"preflight", session, "--fresh-target", "perfeng/test-disposable"}, "vacancy", "read"},
		{[]string{"preflight", session, "--live-writer", "/private/writer"}, "workload-access", "read"},
		{[]string{"create-root", "--", session}, "create-root", "target-write"},
		{[]string{"preflight", "--", session}, "retained-release", "read"},
		{[]string{"create-root", session}, "create-root", "target-write"},
		{[]string{"verify-original", session}, "verify-original", "read"},
	} {
		route, err := cli.Parse(tc.args)
		if err != nil || route.Operation != tc.operation || route.Effect != tc.effect || route.Session != session {
			t.Errorf("%v: got %+v, %v", tc.args, route, err)
		}
	}
}

func TestInvalidArguments(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"preflight"},
		{"unknown"},
		{"acquire-approved", "--untrusted"},
		{"preflight", "--image-reader=bad"},
		{"preflight", "--stage"},
		{"preflight", "--", "--bad"},
		{"preflight", "relative"},
		{"preflight", "/one/../two"},
		{"preflight", "/private canary"},
		{"preflight", "/session", "--image-reader", "--cold-worker"},
		{"preflight", "/session", "--cold-worker", "--cold-worker"},
		{"preflight", "/session", "--fresh-target", "other/test-disposable"},
		{"preflight", "/session", "--live-writer", "relative"},
		{"preflight", "/session", "--sta=foundation"},
		{"preflight", "/session", "extra"},
		{"acquire-approved", "/session", "wrong", "--anonymous"},
		{"acquire-approved", "/session", "sha256:" + strings.Repeat("a", 64)},
		{"sync-root", "/session", "--execute"},
	} {
		if _, err := cli.Parse(args); err == nil || strings.Contains(err.Error(), "private canary") {
			t.Errorf("invalid arguments accepted or disclosed: %v", args)
		}
	}
}
