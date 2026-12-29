package retained

import (
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v2"
)

func TestPullRequestWorkflow(t *testing.T) {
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
				Permissions any
				Steps       []struct {
					Uses, Run string
					With      map[string]string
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
		if entry.Name() == "handoff.yml" && !reflect.DeepEqual(triggers, map[any]any{"workflow_dispatch": triggers["workflow_dispatch"]}) {
			t.Error("release transfers must be manual only")
		}
		if !pr {
			continue
		}
		want := map[any]any{"types": []any{"opened", "edited", "reopened", "synchronize", "ready_for_review"}}
		if !reflect.DeepEqual(triggers["pull_request"], want) || !reflect.DeepEqual(workflow.Permissions, map[string]string{"contents": "read"}) {
			t.Error("expected unfiltered read-only PR checks")
		}
		if len(workflow.Jobs) != 2 || workflow.Jobs["classification"].Name != "${{ github.event_name == 'pull_request' && 'Deployment mechanism classification' || 'Go proposal boundaries' }}" || workflow.Jobs["retained"].Name != "Installed Go preflight" {
			t.Error("missing independent required classification or installed check")
		}
		for id, job := range workflow.Jobs {
			if job.If != "" || job.Permissions != nil || len(job.Steps) == 0 || job.Steps[0].With["ref"] != "${{ github.event.pull_request.head.sha || github.sha }}" || job.Steps[0].With["persist-credentials"] != "false" {
				t.Errorf("%s must check the PR revision without credentials", id)
			}
			var commands string
			for _, step := range job.Steps {
				if !slices.Contains([]string{"", "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "actions/setup-go@4b73464bb391d4059bd26b0524d20df3927bd417", "./.github/actions/stage-cosign"}, step.Uses) {
					t.Errorf("unexpected action %s", step.Uses)
				}
				commands += step.Run
			}
			if id == "classification" {
				for _, test := range []string{"TestInstalled$", "TestInstalledEvidence", "TestArchivedWorkflowPins", "TestCommittedDeclaration$"} {
					if !strings.Contains(commands, test) {
						t.Errorf("missing %s", test)
					}
				}
			}
		}
	}
}
