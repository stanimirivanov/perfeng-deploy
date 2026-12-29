package retained

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v2"
)

func TestWorkflowPinControls(t *testing.T) {
	commit := strings.Repeat("a", 40)
	digest := "docker://ghcr.io/example/action@sha256:" + strings.Repeat("b", 64)
	for _, item := range []struct{ file, template, good, bad string }{
		{"workflow", "jobs: {build: {steps: [{uses: '%s', with: {uses: ignored}}]}}", "example/setup@" + commit, "example/setup@v1"},
		{"workflow", "jobs: {build: {uses: '%s'}}", "example/repo/.github/workflows/build.yml@" + commit, "example/repo/.github/workflows/build.yml@main"},
		{"workflow", "jobs: {build: {steps: [{uses: '%s'}]}}", digest, "docker://ghcr.io/example/action:latest"},
		{"action", "runs: {using: composite, steps: [{uses: '%s'}]}", "$/.github/actions/test", "./../external"},
		{"action", "runs: {using: composite, steps: [{uses: '%s'}]}", "./tools/setup", "example/setup@" + commit[:12]},
		{"action", "runs: {using: docker, image: '%s'}", digest, "docker://ghcr.io/example/action:latest"},
		{"action", "runs: {using: docker, image: '%s'}", "Dockerfile", "../Dockerfile"},
	} {
		for _, ref := range []string{item.good, item.bad, item.good} {
			if err := checkPins([]byte(fmt.Sprintf(item.template, ref)), item.file == "workflow"); (err == nil) != (ref == item.good) {
				t.Fatalf("%s %q: %v", item.template, ref, err)
			}
		}
	}
}

// The CI caller supplies a clean git archive so nested actions outside
// .github are covered without walking ignored checkout state.
func TestArchivedWorkflowPins(t *testing.T) {
	if os.Getenv("PERFENG_CHECK_JOURNEY") == "" {
		return
	}
	root := os.DirFS("../../..")
	workflows, actions := 0, 0
	err := fs.WalkDir(root, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || (path.Ext(name) != ".yaml" && path.Ext(name) != ".yml") {
			return nil
		}
		workflow := path.Dir(name) == ".github/workflows"
		if workflow {
			workflows++
		} else if d.Name() == "action.yml" || d.Name() == "action.yaml" {
			actions++
		} else {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("unexpected workflow or action file %s", name)
		}
		b, err := fs.ReadFile(root, name)
		if err != nil {
			return err
		}
		if err := checkPins(b, workflow); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		return nil
	})
	if err != nil || workflows == 0 || actions == 0 {
		t.Fatalf("workflow inventory %d workflows, %d actions: %v", workflows, actions, err)
	}
	t.Logf("checked %d workflows and %d actions", workflows, actions)
}

var pinnedAction = regexp.MustCompile(`^[^/@[:space:]]+(/[^/@[:space:]]+)+@[0-9a-fA-F]{40}$`)
var pinnedImage = regexp.MustCompile(`^[^@[:space:]]+@sha256:[0-9a-f]{64}$`)

func immutable(ref string, image bool) bool {
	if image || strings.HasPrefix(ref, "docker://") {
		return pinnedImage.MatchString(strings.TrimPrefix(ref, "docker://")) ||
			(image && !strings.HasPrefix(ref, "docker://") && fs.ValidPath(ref) && path.Base(ref) == "Dockerfile")
	}
	if strings.HasPrefix(ref, "./") || strings.HasPrefix(ref, "$/") {
		return fs.ValidPath(ref[2:]) && !strings.Contains(ref, "@")
	}
	return pinnedAction.MatchString(ref)
}

func checkPins(data []byte, workflow bool) error {
	type object = map[any]any
	var doc object
	if err := yaml.UnmarshalStrict(data, &doc); err != nil {
		return err
	}
	check := func(step object) error {
		if value, ok := step["uses"]; ok {
			if ref, _ := value.(string); !immutable(ref, false) {
				return fmt.Errorf("unlocked action %v", value)
			}
		}
		return nil
	}
	steps := func(job object) error {
		if raw, ok := job["steps"]; ok {
			list, ok := raw.([]any)
			if !ok {
				return fmt.Errorf("invalid steps")
			}
			for _, v := range list {
				step, ok := v.(object)
				if !ok {
					return fmt.Errorf("invalid step")
				}
				if err := check(step); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if workflow {
		jobs, _ := doc["jobs"].(object)
		if len(jobs) == 0 {
			return fmt.Errorf("missing jobs")
		}
		for _, v := range jobs {
			job, ok := v.(object)
			if !ok {
				return fmt.Errorf("invalid job")
			}
			if err := check(job); err != nil {
				return err
			}
			if err := steps(job); err != nil {
				return err
			}
		}
		return nil
	}
	runs, ok := doc["runs"].(object)
	if !ok {
		return fmt.Errorf("missing action runs")
	}
	if runs["using"] == "docker" {
		if image, _ := runs["image"].(string); !immutable(image, true) {
			return fmt.Errorf("unlocked container image")
		}
	}
	return steps(runs)
}
