package retained

import (
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v2"
)

func activeChecks(suppress any, commands string) bool {
	return suppress == nil && strings.Contains(commands, "\ngo run ./tests/coverage\n") && strings.Contains(commands, "\ngo test -race -count=1 ./...\n")
}
func TestPullRequestWorkflow(t *testing.T) {
	const required = "\ngo run ./tests/coverage\ngo test -race -count=1 ./...\n"
	if !activeChecks(nil, required) || activeChecks(true, required) || activeChecks(nil, strings.Replace(required, "go run", "# go run", 1)) {
		t.Fatal("suppressed checks")
	}
	const dir = "../../../.github/workflows/"
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".yml") && !strings.HasSuffix(entry.Name(), ".yaml") {
			continue
		}
		var workflow struct {
			On          any `yaml:"on"`
			Permissions map[string]string
			Jobs        map[string]struct {
				Name, If    string
				Continue    any `yaml:"continue-on-error"`
				Env         map[string]string
				Permissions any
				Steps       []struct {
					Uses, Run, If string
					Continue      any `yaml:"continue-on-error"`
					With          map[string]string
				}
			}
		}
		raw := load(t, dir+entry.Name())
		if err := yaml.Unmarshal(raw, &workflow); err != nil {
			t.Fatal(err)
		}
		if workflow.On == "workflow_dispatch" && entry.Name() != "retained-preflight.yml" {
			continue
		}
		triggers, ok := workflow.On.(map[any]any)
		if !ok {
			t.Fatalf("unsupported triggers in %s", entry.Name())
		}
		_, pr := triggers["pull_request"]
		_, target := triggers["pull_request_target"]
		if target || pr != (entry.Name() == "retained-preflight.yml") {
			t.Errorf("unexpected PR routing in %s", entry.Name())
		}
		if entry.Name() != "retained-preflight.yml" && !reflect.DeepEqual(triggers, map[any]any{"workflow_dispatch": triggers["workflow_dispatch"]}) {
			t.Error("release transfers must be manual only")
		}
		if !pr {
			continue
		}
		if !reflect.DeepEqual(triggers["push"], map[any]any{"branches": []any{"main", "feature/issue-312"}}) || !reflect.DeepEqual(triggers["schedule"], []any{map[any]any{"cron": "25 2 * * *"}}) || len(triggers) != 4 {
			t.Fatal("missing or unexpected offline trigger")
		}
		want := map[any]any{"types": []any{"opened", "edited", "reopened", "synchronize", "ready_for_review"}}
		if !reflect.DeepEqual(triggers["pull_request"], want) || !reflect.DeepEqual(workflow.Permissions, map[string]string{"contents": "read"}) {
			t.Error("expected unfiltered read-only PR checks")
		}
		if len(workflow.Jobs) != 2 || workflow.Jobs["classification"].Name != "${{ github.event_name == 'pull_request' && 'Deployment mechanism classification' || 'Go proposal boundaries' }}" || workflow.Jobs["retained"].Name != "Installed Go preflight" {
			t.Error("missing independent required classification or installed check")
		}
		for id, job := range workflow.Jobs {
			if job.Continue != nil || job.If != "" || job.Permissions != nil || len(job.Steps) == 0 || job.Steps[0].With["ref"] != "${{ github.event.pull_request.head.sha || github.sha }}" || job.Steps[0].With["persist-credentials"] != "false" {
				t.Errorf("%s must check the PR revision without credentials", id)
			}
			if job.Env["CGO_ENABLED"] != map[string]string{"classification": "0", "retained": "1"}[id] {
				t.Fatal("incorrect builder mode")
			}
			var commands string
			declaration := 0
			for _, step := range job.Steps {
				if !slices.Contains([]string{"", "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "actions/setup-go@4b73464bb391d4059bd26b0524d20df3927bd417", "./.github/actions/stage-cosign"}, step.Uses) {
					t.Errorf("unexpected action %s", step.Uses)
				}
				if step.Continue != nil {
					t.Fatal("cannot suppress verification failures")
				}
				if step.If != "" {
					if id != "classification" || step.If != "github.event_name == 'pull_request'" || !strings.Contains(step.Run, "--- PASS: TestCommittedDeclaration (") {
						t.Fatal("unexpected conditional step")
					}
					declaration++
				}
				for _, line := range strings.Split(step.Run, "\n") {
					line = strings.TrimSpace(line)
					if !strings.HasPrefix(line, "#") {
						commands += "\n" + line + "\n"
					}
				}
			}
			for _, test := range []string{"git archive HEAD", "TestBootstrapEvidence", "TestInstalledBootstrap$", "--- PASS: TestInstalledBootstrap (", "TestInstalled$", "TestH7", "TestInstalledEvidence", "TestArchivedWorkflowPins", "PERFENG_SEAL", "PERFENG_CHALLENGE", "H7 controls verified"} {
				if !strings.Contains(commands, test) {
					t.Errorf("missing required step %s", test)
				}
			}
			if id == "retained" && !activeChecks(job.Continue, commands) {
				t.Fatal("missing coverage or race")
			}
			if id == "classification" {
				const reference = `echo "d308f972a93741b3127383393068af58565b75d77820f89c9951b2ec672c1a51  $PERFENG_TEST_INSTALLER" | sha256sum --strict -c -`
				if strings.Count(commands, "\n"+reference+"\n") != 1 {
					t.Fatal("missing or changed authorized static reference")
				}
				if declaration != 1 {
					t.Fatal("missing declaration step")
				}
				for _, test := range []string{"TestInstalled$", "TestInstalledEvidence", "TestArchivedWorkflowPins", "TestCommittedDeclaration$"} {
					if !strings.Contains(commands, test) {
						t.Errorf("missing %s", test)
					}
				}
			}
		}
	}
}
