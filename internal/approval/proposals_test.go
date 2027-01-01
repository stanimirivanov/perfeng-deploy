package approval_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"fmt"
	"github.com/stanimirivanov/perfeng-deploy/tests/witness"
	"io/fs"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Observe the earliest Go hold. No legacy writer or lab may be needed to run it.
func proposalHolds(t *testing.T, bin, session string, run *witness.Observation) []string {
	t.Helper()
	common := []string{session, subject, "--registration", session + "/registration", "--checkout-enrollment", session + "/enrollment", "--evidence", session}
	policy := slices.Concat([]string{"policy-publication"}, common, []string{"--endpoint", "https://storage.invalid", "--ca", session + "/ca", "--reader", session + "/reader", "--attempt", session + "/attempt"})
	migration := slices.Concat([]string{"migration"}, common, []string{"--attempt", "original", "--writer-uid", "original-writer", "--ledger-digest", subject})
	type probe struct {
		operation string
		args      []string
	}
	cases := map[string][]probe{
		"preparation-migration-dispatch-hold": {
			{"preview-migration", []string{"preview-migration", session}},
			{"migration", slices.Concat(migration, []string{"--authorization", session + "/authorization", "--submit", session + "/writer"})}},
		"preparation-migration-effect-attribution": {
			{"observe-migration", []string{"observe-migration", session}},
			{"migration", slices.Concat(migration, []string{"--recover", session + "/observation"})}},
		"preparation-baseline-policy-write-gate":       {{"policy-publication", slices.Concat(policy, []string{"--submit", session + "/writer"})}},
		"preparation-baseline-policy-recovery-verdict": {{"policy-publication", slices.Concat(policy, []string{"--resume"})}},
		"checkout-ci-gateway":                          {{"run-status", []string{"run-status", session}}, {"verify-original", []string{"verify-original", session}}},
		"storage-writer-tenure":                        {{"deliver-seaweedfs", []string{"deliver-seaweedfs", session}}},
		"checkout-workload-sync-dispatch":              {{"workload-access", []string{"preflight", session, "--live-writer", session + "/writer"}}, {"sync-postgres", []string{"sync-postgres", session}}, {"sync-seaweedfs", []string{"sync-seaweedfs", session}}},
	}
	rows, err := csv.NewReader(bytes.NewReader(read(t, "../../docs/deployment-mechanisms.csv"))).ReadAll()
	must(t, err)
	before := snapshot(t, session)
	var checked []string
	for _, row := range rows[1:] {
		if row[2] != "proposal-only" {
			continue
		}
		id := row[0]
		if len(cases[id]) == 0 {
			t.Fatalf("unregistered or duplicate proposal %s", id)
		}
		for _, p := range cases[id] {
			cmd := exec.CommandContext(t.Context(), bin, p.args...)
			cmd.Dir = filepath.Dir(session)
			installedEnv(t, cmd)
			var out, diag bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &diag
			err := observedRun(t, run, cmd, p.operation, "", nil)
			want := "perfeng-install " + p.operation + " refused [invalid-input]: Go candidate route unavailable. Deploy: await the implementation and review of this operation.\n"
			if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 1 || out.Len() != 0 || diag.String() != want || snapshot(t, session) != before {
				t.Fatalf("%s: expected installed %s hold without changes, got %v %q %q", id, p.operation, err, out.String(), diag.String())
			}
		}
		if !slices.Contains(strings.Split(row[11], " | "), "internal/approval/journey_test.go::TestInstalled") {
			t.Fatalf("missing installed evidence for %s", id)
		}
		checked = append(checked, id)
		delete(cases, id)
	}
	if len(cases) != 0 {
		t.Fatalf("missing proposal rows: %v", cases)
	}
	slices.Sort(checked)
	return checked
}

func snapshot(t *testing.T, dir string) string {
	h := sha256.New()
	must(t, filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		fmt.Fprintf(h, "%q %v ", path, info.Mode())
		if !d.IsDir() {
			if !info.Mode().IsRegular() {
				return fmt.Errorf("unexpected session member")
			}
			fmt.Fprintf(h, "%x", sha256.Sum256(read(t, path)))
		}
		return nil
	}))
	return fmt.Sprintf("%x", h.Sum(nil))
}
