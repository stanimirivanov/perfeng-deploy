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
	"strconv"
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

func ownerDecision(head inventory, today string) bool {
	r := head["operations-freshness"]
	// The full scoped v1 disposition includes the Operations permalink,
	// exclusions and residual risk. Re-review any replacement as a unit.
	return len(r) == 16 && r[10] == "accept-with-conditions" && r[14] == "https://github.com/stanimirivanov/registry-operations/issues/13#issuecomment-8289397531" &&
		r[15] == "2027-01-29" && today >= "2027-01-01" && today <= r[15] && digest([]byte(strings.Join(r, ",")+"\n")) == "sha256:a5efe661c1f7c45d0d090bda552d46edebc20f0958bca05286da828895bf3472"
}
func check(base, head inventory, body, today string) error {
	if head["operations-freshness"] != nil && !ownerDecision(head, today) {
		return fmt.Errorf("Operations offline disposition unavailable")
	}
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

type repository struct {
	FullName string `json:"full_name"`
}
type changeEvent struct {
	Action     string
	Number     int
	Repository repository
	PR         struct {
		Number     int
		Body       string
		Base, Head struct {
			SHA, Ref string
			Repo     repository
		}
	} `json:"pull_request"`
}

func (ev changeEvent) matches(repo, action, number, base, head string) bool {
	return repo == "stanimirivanov/perfeng-deploy" && repo == ev.Repository.FullName && ev.PR.Base.Repo.FullName == repo && ev.PR.Base.Ref == "main" &&
		sha.MatchString(base) && sha.MatchString(head) && base == ev.PR.Base.SHA && head == ev.PR.Head.SHA && base != head &&
		ev.Number > 0 && ev.PR.Number == ev.Number && strconv.Itoa(ev.Number) == number && ev.Action == action &&
		slices.Contains([]string{"opened", "edited", "reopened", "synchronize", "ready_for_review"}, action)
}
func TestCommittedDeclaration(t *testing.T) {
	file, supplied := os.LookupEnv("PERFENG_PR_EVENT")
	if !supplied {
		t.Skip("requires a PR event")
	}
	if file == "" {
		t.Fatal("empty PR event path")
	}
	var event changeEvent
	b, err := os.ReadFile(file)
	if err != nil || json.Unmarshal(b, &event) != nil || !event.matches(os.Getenv("GITHUB_REPOSITORY"), os.Getenv("PERFENG_ACTION"), os.Getenv("PERFENG_NUMBER"), os.Getenv("PERFENG_BASE"), git(t, "rev-parse", "HEAD")) {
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
	if common != event.PR.Base.SHA || git(t, "status", "--porcelain") != "" {
		t.Fatal("review requires committed inputs")
	}
	verifyEvidence(t, os.Getenv("PERFENG_CHECK_JOURNEY"), head, []byte(raw))
	if err := check(base, head, event.PR.Body, time.Now().UTC().Format(time.DateOnly)); err != nil {
		t.Fatal(err)
	}
	t.Logf("verified PR %d %s %s..%s body %s", event.Number, event.Action, common, event.PR.Head.SHA, digest([]byte(event.PR.Body)))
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
	const today = "2027-01-01"
	if ownerDecision(current, "2026-12-31") {
		t.Fatal("decision applied before authorization")
	}
	if check(current, current, "Mechanisms: none — copy edit", "2027-01-30") == nil {
		t.Fatal("expired Operations decision")
	}
	for _, i := range []int{10, 13, 14, 15} {
		r := current["operations-freshness"]
		old := r[i]
		r[i] = "changed"
		if ownerDecision(current, today) {
			t.Fatal("changed Operations decision")
		}
		r[i] = old
		if !ownerDecision(current, today) {
			t.Fatal("unrestored decision")
		}
	}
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

func TestEventBinding(t *testing.T) {
	const repo = "stanimirivanov/perfeng-deploy"
	var e changeEvent
	a, b := strings.Repeat("a", 40), strings.Repeat("b", 40)
	e.Number, e.PR.Number, e.Action = 1, 1, "edited"
	e.PR.Base.SHA, e.PR.Head.SHA = a, b
	e.Repository.FullName, e.PR.Base.Repo.FullName, e.PR.Base.Ref = repo, repo, "main"
	if !e.matches(repo, "edited", "1", a, b) || e.matches(repo, "synchronize", "1", a, b) || e.matches("fork", "edited", "1", a, b) || e.matches(repo, "edited", "2", a, b) || e.matches(repo, "edited", "1", b, a) {
		t.Fatal("PR event binding")
	}
}
