//go:build h7

package reporting_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestLive binds the H6 decisions to fresh evidence from the exact product
// archive. The historic record supplies expectations only.
func TestLive(t *testing.T) {
	const product = "df8059ebe888384d59026ff1415999f9ed123269"
	root := os.Getenv("H7_PRODUCT_ROOT")
	if !filepath.IsAbs(root) || os.Getenv("PERFENG_JOURNEY_REVISION") != product || os.Getenv("GOPROXY") != "off" || os.Getenv("GOWORK") != "off" {
		t.Fatal("need the offline product archive and bound revision")
	}
	for _, key := range []string{"PERFENG_JOURNEY", "PERFENG_CHECK_JOURNEY", "PERFENG_PR_EVENT", "H6_RUNS"} {
		if _, ok := os.LookupEnv(key); ok {
			t.Fatalf("unexpected %s", key)
		}
	}
	var expected report
	if err := json.Unmarshal(read(t, "../record.json"), &expected); err != nil {
		t.Fatal(err)
	}
	if !t.Run("reference", TestReport) {
		return
	}
	dir := t.TempDir()
	paired := filepath.Join(dir, "paired.json")
	collect := exec.CommandContext(t.Context(), "go", "test", "-count=1", "-v", "-run", "^TestInstalled$", "./internal/approval")
	collect.Dir = root
	collect.Env = append(os.Environ(), "PERFENG_JOURNEY="+paired)
	output, err := collect.CombinedOutput()
	if err != nil || !bytes.Contains(output, []byte("--- PASS: TestInstalled (")) {
		t.Fatalf("paired sessions: %v %s", err, output)
	}
	raw := read(t, paired)
	if bytes.Count(raw, []byte(product)) != 1 {
		t.Fatal("expected exactly one bound product revision")
	}
	stale := filepath.Join(dir, "stale.json")
	if err := os.WriteFile(stale, bytes.Replace(raw, []byte(product), bytes.Repeat([]byte("0"), len(product)), 1), 0600); err != nil {
		t.Fatal(err)
	}
	binary := fmt.Sprintf("%x", sha256.Sum256(read(t, os.Getenv("PERFENG_TEST_INSTALLER"))))
	mode := os.Getenv("CGO_ENABLED")
	fmt.Printf("H7 artifacts cgo=%s installer=%s paired=%x\n", mode, binary, sha256.Sum256(raw))
	for _, want := range expected.Runs {
		cmd := exec.CommandContext(t.Context(), "go", "test", "-count=1", "-json", "-run", "^Test(InstalledEvidence|CandidateBook)$", "./tests/governance/retained")
		cmd.Dir = root
		cmd.Env = os.Environ()
		switch want.Scenario {
		case "complete", "restored":
			cmd.Env = append(cmd.Env, "PERFENG_CHECK_JOURNEY="+paired)
		case "fault":
			cmd.Env = append(cmd.Env, "PERFENG_CHECK_JOURNEY="+stale)
		case "unavailable":
			// Deliberately omit the mandatory journey. The package can still exit zero.
		default:
			t.Fatal("unknown control")
		}
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		events, err := cmd.Output()
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != want.Exit || stderr.Len() != 0 {
			t.Fatalf("%s exit mismatch: %v %s", want.Scenario, err, stderr.String())
		}
		if err := os.WriteFile(filepath.Join(dir, want.Scenario+".jsonl"), events, 0600); err != nil {
			t.Fatal(err)
		}
		states, messages := observe(t, dir, want.Scenario)
		verdict, gaps := decide(states)
		// The verifier independently rebuilds the exact local installer. Dynamic
		// builds may differ between hosts. Retain the full digest in the report.
		wantMessages := slices.Clone(want.Messages)
		for i, s := range wantMessages {
			wantMessages[i] = strings.Replace(s, expectedInstaller, binary, 1)
		}
		if !maps.Equal(states, want.Outcomes) || !slices.Equal(messages, wantMessages) || !slices.Equal(gaps, want.Gaps) || verdict != want.Verdict || t.Failed() {
			t.Fatalf("%s: %v gaps=%v messages=%v", want.Scenario, states, gaps, messages)
		}
		fmt.Printf("H7 control cgo=%s scenario=%s exit=%d package=%s book=%s evidence=%s verdict=%s gaps=%v\n", mode, want.Scenario, cmd.ProcessState.ExitCode(), states["package"], states["TestCandidateBook"], states["TestInstalledEvidence"], verdict, gaps)
	}
	if !bytes.Equal(raw, read(t, paired)) {
		t.Fatal("paired record changed during replay")
	}
	fmt.Printf("H7 controls verified %s cgo=%s\n", product, mode)
}

const expectedInstaller = "216a1f1fa9f6a72b08d4b3466b8fbbc3249ef64bed48eca07084ebbd890aaee4"
