package bootstrap_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stanimirivanov/deployment-primitives/lock"
	"github.com/stanimirivanov/perfeng-deploy/internal/bootstrap"
	"github.com/stanimirivanov/perfeng-deploy/internal/preflight"
)

func TestSessionExclusion(t *testing.T) {
	session := t.TempDir()
	digest := "sha256:" + strings.Repeat("a", 64)
	if err := os.Chmod(session, 0755); err != nil {
		t.Fatal(err)
	}
	if err := bootstrap.Acquire(t.Context(), session, digest); !errors.Is(err, preflight.ErrSession) {
		t.Fatal(err)
	}
	if err := os.Chmod(session, 0700); err != nil {
		t.Fatal(err)
	}
	h, err := lock.Acquire(t.Context(), lock.Scope{Directory: session})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	err = bootstrap.Acquire(ctx, session, digest)
	if !errors.Is(err, bootstrap.ErrState) || ctx.Err() != context.DeadlineExceeded {
		t.Fatalf("concurrent writer crossed lock: %v", err)
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if err := bootstrap.Acquire(t.Context(), session, digest); !errors.Is(err, bootstrap.ErrIO) {
		t.Fatalf("missing records after unlocking: %v", err)
	}
	entries, err := os.ReadDir(session)
	if err != nil || len(entries) != 0 {
		t.Fatal("refusal changed session")
	}
}
