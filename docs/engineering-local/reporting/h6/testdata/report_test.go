// Reporting example only. Run explicitly from the repository root.
package reporting_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Freeze the obligations separately from the reported observations.
var required = []string{"package", "TestCandidateBook", "TestInstalledEvidence"}

const target = "github.com/stanimirivanov/perfeng-deploy/tests/governance/retained"

type run struct {
	Scenario, Verdict string
	Exit              int
	Outcomes          map[string]string
	Gaps, Messages    []string
}

type report struct {
	ID, Repository, Owner, Revision  string
	Package, Command, Profile, Level string
	Claim, Expected, Retry, Limits   string
	Required                         []string
	Controls                         struct{ Fault, Unavailable string }
	Runs                             []run
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestReport(t *testing.T) {
	var r report
	if err := json.Unmarshal(read(t, "../record.json"), &r); err != nil {
		t.Fatal(err)
	}
	if r.ID != "H6" || r.Profile != "Development" || r.Level != "offline reporting" ||
		r.Repository != "stanimirivanov/perfeng-deploy" || r.Owner != "Perfeng installer owner" ||
		r.Command != "go test -count=1 -json -run '^Test(InstalledEvidence|CandidateBook)$' ./tests/governance/retained" {
		t.Fatal("wrong owner, scope or command")
	}
	if r.Package != target || r.Revision != "6613000ef98e5a533bf6f33b9541823e462bc9ea" || !slices.Equal(r.Required, required) {
		t.Fatal("wrong package, revision or mandatory inventory")
	}
	want := []struct {
		name, verdict string
		exit          int
		exceptions    map[string]string
	}{
		{"complete", "pass", 0, nil},
		{"fault", "fail", 1, map[string]string{"package": "fail", "TestInstalledEvidence": "fail"}},
		{"unavailable", "blocked", 0, map[string]string{"TestInstalledEvidence": "skip"}},
		{"restored", "pass", 0, nil},
	}
	if len(r.Runs) != len(want) {
		t.Fatal("incomplete or extra controls")
	}
	for i, c := range r.Runs {
		w := want[i]
		expected := map[string]string{}
		for _, k := range required {
			expected[k] = "pass"
		}
		maps.Copy(expected, w.exceptions)
		if c.Scenario != w.name || c.Exit != w.exit || !maps.Equal(c.Outcomes, expected) {
			t.Fatalf("%s: wrong exit or observations %v", w.name, c)
		}
		verdict, gaps := decide(c.Outcomes)
		if verdict != w.verdict || verdict != c.Verdict || !slices.Equal(gaps, c.Gaps) {
			t.Fatalf("%s: computed %s, gaps %v, recorded %s %v", w.name, verdict, gaps, c.Verdict, c.Gaps)
		}
		if dir, ok := os.LookupEnv("H6_RUNS"); ok {
			got, messages := observe(t, dir, w.name)
			if !slices.Equal(messages, c.Messages) {
				t.Errorf("%s: diagnostic messages differ from the record", w.name)
			}
			v, missing := decide(got)
			t.Logf("%s: %s, gaps %v, observations %v", w.name, v, missing, got)
			if !maps.Equal(got, c.Outcomes) {
				t.Errorf("%s: replay differs from record", w.name)
			}
		}
	}
	if string(read(t, "../results.md")) != summary(r) {
		t.Fatal("human summary differs from the checked record")
	}
}

func TestIncompleteEvidence(t *testing.T) {
	for _, lost := range required {
		got := map[string]string{}
		for _, k := range required {
			if k != lost {
				got[k] = "pass"
			}
		}
		for _, state := range []string{"absent", "skip"} {
			if state == "skip" {
				got[lost] = state
			}
			v, gaps := decide(got)
			if v != "blocked" || !slices.Equal(gaps, []string{lost}) {
				t.Fatalf("%s %s: %s %v", lost, state, v, gaps)
			}
		}
		if lost != "TestInstalledEvidence" {
			got["TestInstalledEvidence"] = "fail"
			if v, gaps := decide(got); v != "fail" || !slices.Equal(gaps, []string{lost}) {
				t.Fatalf("failure masked or gap lost: %s %v", v, gaps)
			}
		}
	}
}

func summary(r report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# H6 · %s\n\n%s · %s · %s · %s\n\n", r.Claim, r.Repository, r.Owner, r.Profile, r.Level)
	fmt.Fprintf(&b, "Tested `%s` against [this inventory](record.json). [Replay and profile limits](README.md).\n\n%s\n\n", r.Revision, r.Expected)
	fmt.Fprintf(&b, "| Scenario | Exit | %s | Verdict |\n|---|---|%s\n", strings.Join(required, " | "), strings.Repeat("---|", len(required)+1))
	for _, c := range r.Runs {
		fmt.Fprintf(&b, "| %s | %d | ", c.Scenario, c.Exit)
		for _, k := range required {
			fmt.Fprintf(&b, "%s | ", c.Outcomes[k])
		}
		fmt.Fprintf(&b, "**%s** |\n", c.Verdict)
	}
	fmt.Fprintf(&b, "\n%s %s\n\n**Retry.** %s\n\n**Still open.** %s\n", r.Controls.Fault, r.Controls.Unavailable, r.Retry, r.Limits)
	return b.String()
}

func decide(status map[string]string) (string, []string) {
	verdict := "pass"
	var gaps []string
	for _, k := range required {
		switch status[k] {
		case "pass":
		case "fail":
			verdict = "fail"
		default:
			gaps = append(gaps, k)
		}
	}
	if verdict == "pass" && len(gaps) > 0 {
		verdict = "blocked"
	}
	return verdict, gaps
}

// Compare fresh go test -json observations without retaining paths or timings.
func observe(t *testing.T, dir, name string) (map[string]string, []string) {
	var messages []string
	t.Helper()
	if !filepath.IsAbs(dir) {
		t.Fatal("H6_RUNS must be an absolute directory")
	}
	stream := json.NewDecoder(bytes.NewReader(read(t, filepath.Join(dir, name+".jsonl"))))
	seen := map[string]string{}
	for _, k := range required {
		seen[k] = "absent"
	}
	fault := false

	for {
		var e struct{ Package, Action, Test, Output string }
		err := stream.Decode(&e)
		if err == io.EOF {
			break
		}
		if err != nil || e.Package != target || (seen["package"] != "absent" && seen["package"] != "running") {
			t.Fatalf("%s: malformed, foreign or extra event %v", name, err)
		}
		key := e.Test
		if key == "" {
			key = "package"
		}
		if _, ok := seen[key]; !ok || e.Test == "package" {
			t.Fatalf("%s: unexpected test %s", name, key)
		}
		switch e.Action {
		case "start", "run":
			if (e.Action == "start") != (e.Test == "") || (e.Test != "" && seen["package"] != "running") || seen[key] != "absent" {
				t.Fatalf("%s: invalid start %s", name, key)
			}
			seen[key] = "running"
		case "pass", "fail", "skip":
			if seen[key] != "running" {
				t.Fatalf("%s: unmatched completion %s", name, key)
			}
			seen[key] = e.Action
		case "output":
			if file, msg, ok := strings.Cut(strings.TrimSpace(e.Output), ": "); ok && e.Test != "" && strings.Contains(file, ".go:") {
				messages = append(messages, key+" · "+msg)
			}
			if key == "TestInstalledEvidence" && seen[key] == "running" {
				if strings.HasSuffix(strings.TrimSpace(e.Output), ": missing, stale or conflicting installed evidence") {
					fault = true
				}
			}
		}
	}
	if fault != (name == "fault") {
		t.Errorf("%s: wrong fault observation", name)
	}
	slices.Sort(messages)
	return seen, messages
}
