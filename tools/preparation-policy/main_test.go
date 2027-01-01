package main

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/stanimirivanov/perfeng-deploy/internal/release"
	"github.com/stanimirivanov/perfeng-deploy/internal/retained"
)

func TestAdapterUsesAcquisitionDecision(t *testing.T) {
	for _, tc := range []struct{ fixture, want string }{
		{"bootstrap", "{\"violation\":\"\"}\n"},
		{"bootstrap-writable", "{\"violation\":\"container migrate: preparation containers must use a read-only root filesystem\"}\n"},
	} {
		layout := "../../tests/fixtures/" + tc.fixture + "/layout/"
		raw, err := os.ReadFile(layout + "descriptor.json")
		if err != nil {
			t.Fatal(err)
		}
		var manifest struct{ Layers []struct{ Digest string } }
		if err := json.Unmarshal(raw, &manifest); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(layout + "blobs/sha256/" + manifest.Layers[0].Digest[7:])
		if err != nil {
			t.Fatal(err)
		}
		layer, err := release.Layer(f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		job, err := retained.Decode(layer["preparation/0007.json"])
		if err != nil {
			t.Fatal(err)
		}
		template, err := json.Marshal(job["spec"].(map[string]any)["template"])
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := check(bytes.NewReader(template), &out); err != nil || out.String() != tc.want {
			t.Fatalf("%s: %v %q", tc.fixture, err, out.String())
		}
		if (release.CheckPreparation(layer) == nil) != (tc.fixture == "bootstrap") {
			t.Fatal("acquisition and adapter differ")
		}
	}
}
