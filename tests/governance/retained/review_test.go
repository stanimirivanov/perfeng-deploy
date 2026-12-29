// Package retained checks the declaration against the PR's committed inventory.
// The required PR job verifies signed controls independently of the build job.
package retained

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

const table = "docs/deployment-mechanisms.csv"
const header = "id,stage,scope,location,guarantee,substrate,version,class,standard_alternative,owner,disposition,conformance,follow_up,rationale,owner_acceptance,review_by"

type inventory map[string][]string

var identifier = regexp.MustCompile("^[a-z][a-z0-9-]*$")
var comments = regexp.MustCompile("(?s)<!--.*?(-->|$)")
var none = regexp.MustCompile(`^none\s+[—-]\s+\S.*$`)
var sha = regexp.MustCompile("^[a-f0-9]{40}$")

func parse(raw string) (inventory, error) {
	lines, err := csv.NewReader(strings.NewReader(raw)).ReadAll()
	if err != nil || len(lines) < 2 || !slices.Equal(lines[0], strings.Split(header, ",")) {
		return nil, fmt.Errorf("invalid inventory CSV or columns")
	}
	result := inventory{}
	for _, r := range lines[1:] {
		for _, v := range r[:14] {
			if strings.TrimSpace(v) == "" {
				return nil, fmt.Errorf("missing inventory value")
			}
		}
		id, scope, class, decision := r[0], r[2], r[7], r[10]
		if !identifier.MatchString(id) || result[id] != nil || !slices.Contains([]string{"shipped", "candidate", "retired", "proposal-only"}, scope) || !slices.Contains([]string{"custom", "standard"}, class) || !slices.Contains([]string{"pending", "replace", "accept", "accept-with-conditions"}, decision) {
			return nil, fmt.Errorf("invalid or duplicate inventory row %s", id)
		}
		if r[15] != "" {
			if _, err := time.Parse(time.DateOnly, r[15]); err != nil {
				return nil, fmt.Errorf("invalid review date for %s", id)
			}
		}
		if scope == "proposal-only" && (class != "custom" || decision != "pending" || r[14] != "" || r[15] != "") {
			return nil, fmt.Errorf("invalid proposal %s", id)
		}
		if class == "custom" && strings.HasPrefix(decision, "accept") && (!strings.HasPrefix(r[14], "https://") || r[15] == "") {
			return nil, fmt.Errorf("missing owner evidence for %s", id)
		}
		result[id] = r
	}
	return result, nil
}

func check(base, head inventory, body, today string) error {
	var lines []string
	for _, line := range strings.Split(comments.ReplaceAllString(body, ""), "\n") {
		if v, ok := strings.CutPrefix(line, "Mechanisms:"); ok {
			lines = append(lines, strings.TrimSpace(v))
		}
	}
	if len(lines) != 1 {
		return fmt.Errorf("declare exactly one Mechanisms line")
	}
	declared := map[string]bool{}
	if !none.MatchString(lines[0]) {
		for _, v := range strings.Split(lines[0], ",") {
			id := strings.TrimSpace(v)
			if declared[id] || head[id] == nil {
				return fmt.Errorf("duplicate or unknown mechanism %q", id)
			}
			declared[id] = true
		}
	}
	for id := range base {
		if head[id] == nil {
			return fmt.Errorf("restore deleted mechanism %s", id)
		}
	}
	for id, r := range head {
		if !slices.Equal(base[id], r) && !declared[id] {
			return fmt.Errorf("undeclared inventory change %s", id)
		}
		if !declared[id] || r[2] == "proposal-only" || r[2] == "retired" {
			continue
		}
		promoted := base[id] != nil && base[id][2] == "proposal-only"
		if r[10] == "pending" || (promoted || r[7] == "custom") && (r[7] != "custom" || !strings.HasPrefix(r[10], "accept") || r[15] < today) {
			return fmt.Errorf("%s requires current scoped owner disposition", id)
		}
	}
	return nil
}

func git(t *testing.T, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = "../../.."
	b, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(string(b), "\n")
}
func TestCommittedDeclaration(t *testing.T) {
	file, supplied := os.LookupEnv("PERFENG_PR_EVENT")
	if !supplied {
		t.Skip("requires a PR event")
	}
	if file == "" {
		t.Fatal("empty PR event path")
	}
	var event struct {
		PR struct {
			Body       string
			Base, Head struct{ SHA string }
		} `json:"pull_request"`
	}
	b, err := os.ReadFile(file)
	if err != nil || json.Unmarshal(b, &event) != nil || !sha.MatchString(event.PR.Base.SHA) || event.PR.Head.SHA != git(t, "rev-parse", "HEAD") {
		t.Fatal("invalid PR base or head")
	}
	common := git(t, "merge-base", event.PR.Base.SHA, event.PR.Head.SHA)
	base, err := parse(git(t, "show", common+":"+table))
	if err != nil {
		t.Fatal(err)
	}
	raw := git(t, "show", event.PR.Head.SHA+":"+table) + "\n"
	head, err := parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if git(t, "diff", "--name-only", event.PR.Head.SHA, "--", table, "docs/installer-runbook.md", "cmd", "internal", "go.mod", "go.sum") != "" {
		t.Fatal("review requires committed inputs")
	}
	verifyEvidence(t, os.Getenv("PERFENG_CHECK_JOURNEY"), head, []byte(raw))
	if err := check(base, head, event.PR.Body, time.Now().UTC().Format(time.DateOnly)); err != nil {
		t.Fatal(err)
	}
}
func TestDecisions(t *testing.T) {
	b, err := os.ReadFile("../../../" + table)
	if err != nil {
		t.Fatal(err)
	}
	current, err := parse(string(b))
	if err != nil {
		t.Fatal(err)
	}
	const today = "2026-12-29"
	for _, tc := range []struct {
		body string
		pass bool
	}{
		{"Mechanisms: none — copy edit", true}, {"Mechanisms: oci-proof-subject", true}, {"<!-- Mechanisms: oci-proof-subject -->", false}, {"Mechanisms: unknown", false}, {"Mechanisms: oci-proof-subject,oci-proof-subject", false}, {"Mechanisms: none", false}, {"Mechanisms: oci-proof-subject\nMechanisms: build-provenance", false},
	} {
		if (check(current, current, tc.body, today) == nil) != tc.pass {
			t.Fatal(tc.body)
		}
	}
	row := slices.Clone(current["oci-proof-subject"])
	row[7] = "custom"
	row[10] = "pending"
	changes := inventory{row[0]: row}
	if check(nil, changes, "Mechanisms: oci-proof-subject", today) == nil {
		t.Fatal("pending accepted")
	}
	row[10] = "accept"
	row[14] = "https://example.invalid/review"
	row[15] = "2026-12-28"
	if check(nil, changes, "Mechanisms: oci-proof-subject", today) == nil {
		t.Fatal("expired accepted")
	}
	row[15] = today
	if check(nil, changes, "Mechanisms: oci-proof-subject", today) != nil || check(nil, changes, "Mechanisms: none — copy edit", today) == nil || check(changes, nil, "Mechanisms: none — copy edit", today) == nil {
		t.Fatal("incorrect inventory delta")
	}
}
