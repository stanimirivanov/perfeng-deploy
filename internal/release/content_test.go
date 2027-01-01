package release_test

import (
	"bytes"
	"os"
	"testing"

	"github.com/stanimirivanov/perfeng-deploy/internal/release"
)

func TestEnrolledRelease(t *testing.T) {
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
	for _, fault := range []string{"valid", "capability", "project", "root", "missing", "extra", "handoff", "sbom", "contract", "stage", "child"} {
		t.Run(fault, func(t *testing.T) {
			installer := layer("40a6ddc98d4074666ac806013865e1c39b09424df69702497d37342b90b3c844")
			workload := layer("4de041a454960d6c6409c31cc87143a63e347e8bf23ffd9545f29423e363209b")
			enrollment := layer("c46d56e8e43a7b829299730f9e1803e4242d00b8376da1e15eff250975f6a1ff")
			caps := []any{"v1"}
			child := w
			switch fault {
			case "capability":
				caps[0] = "v2"
			case "project":
				installer["payload.json"] = bytes.ReplaceAll(installer["payload.json"], []byte("perfeng-checkout-439"), []byte("default"))
			case "root":
				installer["root.json"] = bytes.ReplaceAll(installer["root.json"], []byte(e), []byte(w))
			case "child":
				child = e
			case "missing":
				delete(workload, "apps/service/0001.json")
			case "extra":
				enrollment["root/9999.json"] = []byte("{}")
			case "handoff", "sbom":
				installer[fault+".json"] = []byte("{}")
			case "contract":
				installer["delivery.json"] = bytes.ReplaceAll(installer["delivery.json"], []byte(`"password"`), []byte(`"different"`))
			case "stage":
				installer["delivery.json"] = bytes.ReplaceAll(installer["delivery.json"], []byte(`"preparation"`), []byte(`"workloads"`))
			}
			index, err := release.Inspect(installer, workload, enrollment, caps, child, e)
			if fault == "valid" {
				if err != nil || index == nil {
					t.Fatal(err)
				}
			} else if err == nil || index != nil {
				t.Fatal("invalid inventory accepted")
			}
		})
	}
}
