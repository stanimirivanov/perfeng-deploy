package layout_test

import (
	"encoding/json"
	"github.com/stanimirivanov/perfeng-deploy/internal/retained"
	"os"
	"strings"
	"testing"

	"github.com/stanimirivanov/perfeng-deploy/internal/layout"
)

func TestProofManifestBindsExactSubject(t *testing.T) {
	subject := layout.Object{Digest: "sha256:" + strings.Repeat("a", 64), Size: 99}
	bundle := "application/vnd.dev.sigstore.bundle.v0.3+json"
	manifest := "application/vnd.oci.image.manifest.v1+json"
	for _, fault := range []string{"valid", "wrong-subject", "wrong-size", "extra-layer", "wrong-artifact", "ambiguous-size", "foreign-field"} {
		t.Run(fault, func(t *testing.T) {
			ref := map[string]any{"mediaType": manifest, "digest": subject.Digest, "size": json.Number("99")}
			config := map[string]any{"mediaType": "application/vnd.oci.empty.v1+json", "digest": "sha256:" + strings.Repeat("b", 64), "size": json.Number("2"), "artifactType": bundle}
			layer := map[string]any{"mediaType": bundle, "digest": "sha256:" + strings.Repeat("c", 64), "size": json.Number("123")}
			doc := map[string]any{"schemaVersion": json.Number("2"), "mediaType": manifest, "artifactType": bundle, "subject": ref, "config": config, "layers": []any{layer}}
			switch fault {
			case "wrong-subject":
				ref["digest"] = "sha256:" + strings.Repeat("d", 64)
			case "wrong-size":
				ref["size"] = json.Number("98")
			case "extra-layer":
				doc["layers"] = []any{layer, layer}
			case "wrong-artifact":
				config["artifactType"] = "other"
			case "ambiguous-size":
				layer["size"] = json.Number("123.0")
			case "foreign-field":
				layer["urls"] = []any{"https://example.invalid"}
			}
			got, err := layout.ParseManifest(doc, "proof", &subject)
			if fault == "valid" {
				if err != nil || got.Layer.Digest != layer["digest"] || got.Layer.Size != 123 {
					t.Fatalf("got %+v (%v)", got, err)
				}
			} else if err == nil {
				t.Fatalf("admitted %s", fault)
			}
		})
	}
}

func TestChildSelectionAndIndex(t *testing.T) {
	pkg := "ghcr.io/stanimirivanov/perfeng-deploy/argo"
	w := "sha256:" + strings.Repeat("a", 64)
	e := "sha256:" + strings.Repeat("b", 64)
	doc := map[string]any{"format": "perfeng.release.v2", "targetCapabilities": []any{"v1"}, "workload": pkg + "@" + w, "enrollment": pkg + "@" + e}
	gotW, gotE, err := layout.ParseChildren(doc, pkg)
	if err != nil || gotW != w || gotE != e {
		t.Fatalf("unexpected edge decision %s, %s, %v", gotW, gotE, err)
	}
	doc["enrollment"] = "ghcr.io/other/argo@" + e
	if _, _, err := layout.ParseChildren(doc, pkg); err == nil {
		t.Fatal("accepted foreign package")
	}
	manifest := "application/vnd.oci.image.manifest.v1+json"
	root := "sha256:" + strings.Repeat("c", 64)
	row := func(d string) map[string]any {
		return map[string]any{"mediaType": manifest, "digest": d, "size": json.Number("10")}
	}
	index := map[string]any{"schemaVersion": json.Number("2"), "manifests": []any{row(root), row(w), row(e)}}
	expected := []layout.Object{{Digest: root, Size: 10}, {Digest: w, Size: 10}, {Digest: e, Size: 10}}
	if err := layout.CheckIndex(index, expected); err != nil {
		t.Fatal(err)
	}
	index["manifests"] = []any{row(root), row(w), row(w)}
	if err := layout.CheckIndex(index, expected); err == nil {
		t.Fatal("accepted duplicate root replacing enrollment")
	}
}

func TestBootstrapArgoType(t *testing.T) {
	for _, name := range []string{"ee81427d876d9dc5d5323fd248e0d20a3d47725983563e5ae649762d180fbb7b", "ce5e7a8cda845a373d5391502322ad9cd62becc3654e624892cddbfb3b0beabd"} {
		raw, err := os.ReadFile("../../tests/fixtures/installer-provenance/layout/blobs/sha256/" + name)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := retained.Decode(raw)
		if err != nil {
			t.Fatal(err)
		}
		original, err := layout.ParseManifest(doc, "argo", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := layout.ParseAcquiredArgo(doc); err == nil {
			t.Fatal("untagged Argo admitted")
		}
		for _, typ := range []string{"application/vnd.oci.empty.v1+json", "foreign", "application/vnd.oci.empty.v1+json"} {
			doc["artifactType"] = typ
			got, err := layout.ParseAcquiredArgo(doc)
			if typ == "foreign" {
				if err == nil {
					t.Fatal("wrong type admitted")
				}
			} else if err != nil || got != original {
				t.Fatalf("binding changed: %+v %v", got, err)
			}
		}
	}
}
