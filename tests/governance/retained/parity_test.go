package retained

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Observe test events as well as process status. An absent, duplicated or
// skipped mandatory test cannot be rescued by a successful package exit.
func outcome(events []byte, exit int) string {
	states := map[string]string{}
	for line := range bytes.Lines(events) {
		var event struct{ Package, Test, Action string }
		if json.Unmarshal(line, &event) != nil || event.Package != "github.com/stanimirivanov/perfeng-deploy/tests/governance/retained" {
			return "blocked"
		}
		switch event.Action {
		case "pass", "fail", "skip":
			if states[event.Test] != "" {
				return "blocked"
			}
			states[event.Test] = event.Action
		}
	}
	want := map[string]string{"": "pass", "TestCandidateBook": "pass", "TestInstalledEvidence": "pass"}
	if exit == 0 && maps.Equal(states, want) {
		return "pass"
	}
	want[""] = "fail"
	want["TestInstalledEvidence"] = "fail"
	if exit == 1 && maps.Equal(states, want) {
		return "fail"
	}
	return "blocked"
}

func TestH7(t *testing.T) {
	file := journeyPath(t)
	raw := load(t, file)
	revision := os.Getenv("PERFENG_JOURNEY_REVISION")
	mode := os.Getenv("CGO_ENABLED")
	bin := os.Getenv("PERFENG_TEST_INSTALLER")
	installer := load(t, bin)
	if !sha.MatchString(revision) || bytes.Count(raw, []byte(revision)) != 1 || mode != "0" && mode != "1" {
		t.Fatal("unbound parity run")
	}
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	stale := write("stale", bytes.Replace(raw, []byte(revision), bytes.Repeat([]byte("0"), 40), 1))
	bad := write("installer", append(bytes.Clone(installer), '!'))
	fmt.Printf("H7 source=%s cgo=%s installer=%s paired=%s book=%s inventory=%s\n", revision, mode, digest(installer), digest(raw), digest(load(t, "../../../docs/installer-runbook.md")), digest(load(t, "../../../"+table)))
	for _, tc := range []struct {
		name, path, exe, want, message string
		exit                           int
	}{
		{"complete", file, bin, "pass", "verified installer", 0},
		{"fault", stale, bin, "fail", "missing, stale or conflicting installed evidence", 1},
		{"unavailable", "", bin, "blocked", "requires archived installed evidence", 0},
		{"damaged", file, bad, "fail", "installed bytes differ", 1},
		{"missing", dir + "/absent", bin, "fail", "no such file", 1},
		{"restored", file, bin, "pass", "verified installer", 0},
	} {
		cmd := exec.CommandContext(t.Context(), "go", "test", "-count=1", "-json", "-run", "^Test(InstalledEvidence|CandidateBook)$", ".")
		for _, env := range os.Environ() {
			key, _, _ := strings.Cut(env, "=")
			if key != "PERFENG_TEST_INSTALLER" && key != "PERFENG_CHECK_JOURNEY" {
				cmd.Env = append(cmd.Env, env)
			}
		}
		cmd.Env = append(cmd.Env, "PERFENG_TEST_INSTALLER="+tc.exe)
		if tc.path != "" {
			cmd.Env = append(cmd.Env, "PERFENG_CHECK_JOURNEY="+tc.path)
		}
		var diag bytes.Buffer
		cmd.Stderr = &diag
		log, err := cmd.Output()
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != tc.exit || diag.Len() != 0 || outcome(log, tc.exit) != tc.want || !bytes.Contains(log, []byte(tc.message)) {
			t.Fatalf("unexpected %s control: %v", tc.name, err)
		}
		fmt.Printf("H7 control cgo=%s scenario=%s exit=%d verdict=%s\n", mode, tc.name, tc.exit, tc.want)
	}
	if !bytes.Equal(installer, load(t, bin)) || !bytes.Equal(raw, load(t, file)) {
		t.Fatal("original evidence changed")
	}
	fmt.Printf("H7 controls verified %s cgo=%s\n", revision, mode)
}
