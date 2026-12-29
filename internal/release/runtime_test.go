package release_test

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/stanimirivanov/perfeng-deploy/internal/release"
)

// Rebind a modified Deployment and ConfigMap to their new indexed bytes.
// Getting to the old handoff comparison distinguishes a parsed job from one
// rejected earlier, without manufacturing an accepted inventory.
func TestRuntimeInputs(t *testing.T) {
	type doc = map[string]any
	encode := func(v any) []byte {
		raw, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		return append(raw, '\n')
	}
	parse := func(b []byte) doc {
		var m doc
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	layer := func(id string) map[string][]byte {
		f, err := os.Open("../../tests/fixtures/installer-provenance/layout/blobs/sha256/" + id)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		files, err := release.Layer(f)
		if err != nil {
			t.Fatal(err)
		}
		return files
	}
	const w = "sha256:ee81427d876d9dc5d5323fd248e0d20a3d47725983563e5ae649762d180fbb7b"
	const e = "sha256:ce5e7a8cda845a373d5391502322ad9cd62becc3654e624892cddbfb3b0beabd"
	for _, tc := range []struct{ name, extra, want string }{
		{"literal", "", "retained handoff mismatch"},
		{"second document", "---\nkind: ConfigMap\n", "invalid runtime template"},
		{"unknown reference", "", "unsupported reference form"},
		{"pod top level", "", "unsupported reference form"},
		{"pod spec", "", "retained handoff mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			installer := layer("40a6ddc98d4074666ac806013865e1c39b09424df69702497d37342b90b3c844")
			workload := layer("4de041a454960d6c6409c31cc87143a63e347e8bf23ffd9545f29423e363209b")
			enrollment := layer("c46d56e8e43a7b829299730f9e1803e4242d00b8376da1e15eff250975f6a1ff")
			index := parse(installer["payload.json"])
			index["runtimeTemplates"].(doc)["deployment"] = "control-plane"
			index["stages"] = append(index["stages"].([]any), "run")
			path := "apps/service/0001.json"
			deployment := parse(workload[path])
			template := deployment["spec"].(doc)["template"].(doc)
			template["metadata"] = doc{"labels": doc{"secretName": "literal"}}
			pod := template["spec"].(doc)
			if tc.name == "unknown reference" {
				pod["secretName"] = "unhandled"
			}
			pod["containers"].([]any)[0].(doc)["env"] = []doc{{"name": "NAMESPACE", "value": "perf-platform"}}
			pod["volumes"] = []doc{{"name": "registry", "configMap": doc{"name": "templates", "items": []doc{{"key": "job", "path": "jobs/example.yaml"}}}}}
			if strings.HasPrefix(tc.name, "pod ") {
				deployment["kind"] = "Pod"
				deployment["apiVersion"] = "v1"
				deployment["spec"] = pod
				target := pod
				if tc.name == "pod top level" {
					target = deployment
				}
				target["nodeSelector"] = doc{"secretName": "literal"}
			}
			workload[path] = encode(deployment)
			members := index["members"].([]any)
			members[1].(doc)["digest"] = fmt.Sprintf("sha256:%x", sha256.Sum256(workload[path]))
			row := parse(encode(members[1]))
			cm := fmt.Sprintf("apps/service/%04d.json", len(members))
			job := "apiVersion: batch/v1\nkind: Job\nmetadata: {}\nspec: {template: {spec: {containers: []}}}\n" + tc.extra
			workload[cm] = encode(doc{"apiVersion": "v1", "kind": "ConfigMap", "metadata": doc{"name": "templates"}, "data": doc{"job": job}})
			row["path"] = cm
			row["digest"] = fmt.Sprintf("sha256:%x", sha256.Sum256(workload[cm]))
			index["members"] = append(members, row)
			installer["payload.json"] = encode(index)
			_, err := release.Inspect(installer, workload, enrollment, []any{"v1"}, w, e)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %s, got %v", tc.want, err)
			}
		})
	}
}
