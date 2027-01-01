package layout_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stanimirivanov/perfeng-deploy/internal/approval"
	"github.com/stanimirivanov/perfeng-deploy/internal/layout"
)

func TestPhysicalGraphRejectsMissingOrChangedMember(t *testing.T) {
	const manifestType = "application/vnd.oci.image.manifest.v1+json"
	const layerType = "application/vnd.oci.image.layer.v1.tar+gzip"
	const emptyType = "application/vnd.oci.empty.v1+json"
	const bundleType = "application/vnd.dev.sigstore.bundle.v0.3+json"
	const configType = "application/vnd.perfeng.release.config.v2+json"
	const releases = "ghcr.io/stanimirivanov/perfeng-deploy/releases@"
	const argo = "ghcr.io/stanimirivanov/perfeng-deploy/argo@"
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "blobs/sha256"), 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	encode := func(value any) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	put := func(media string, raw []byte) map[string]any {
		t.Helper()
		digest := fmt.Sprintf("%x", sha256.Sum256(raw))
		write("blobs/sha256/"+digest, raw)
		return map[string]any{"mediaType": media, "digest": "sha256:" + digest, "size": len(raw)}
	}
	manifest := func(config, layer map[string]any) map[string]any {
		return map[string]any{"schemaVersion": 2, "mediaType": manifestType, "config": config, "layers": []any{layer}}
	}
	empty := put(emptyType, []byte("{}"))
	workload := put(layerType, []byte("synthetic workload bytes"))
	w := put(manifestType, encode(manifest(empty, workload)))
	e := put(manifestType, encode(manifest(empty, put(layerType, []byte("synthetic enrollment bytes")))))
	config := put(configType, encode(map[string]any{"format": "perfeng.release.v2", "targetCapabilities": []string{"v1"}, "workload": argo + w["digest"].(string), "enrollment": argo + e["digest"].(string)}))
	dRaw := encode(manifest(config, put(layerType, []byte("synthetic installer bytes"))))
	d := put(manifestType, dRaw)
	write("descriptor.json", dRaw)
	proofConfig := map[string]any{"mediaType": emptyType, "digest": empty["digest"], "size": 2, "artifactType": bundleType}
	proof := manifest(proofConfig, put(bundleType, []byte("synthetic proof bytes")))
	proof["subject"], proof["artifactType"] = d, bundleType
	p := put(manifestType, encode(proof))
	write("oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`))
	write("index.json", encode(map[string]any{"schemaVersion": 2, "manifests": []any{d, w, e}}))
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	decode := func(raw []byte) (map[string]any, error) {
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		var doc map[string]any
		err := decoder.Decode(&doc)
		return doc, err
	}
	selection := approval.Selection{Descriptor: releases + d["digest"].(string), Bundle: releases + p["digest"].(string)}
	check := func() (*layout.PhysicalGraph, error) { return layout.VerifyGraph(t.Context(), root, selection, decode) }
	graph, err := check()
	if err != nil {
		t.Fatal(err)
	}
	if graph.Workload != w["digest"] || graph.Proof != p["digest"] {
		t.Fatal("wrong graph selection")
	}
	graph.Close()
	// Refuse each broken decode edge independently of blob custody.
	for i := 1; i <= 7; i++ {
		calls := 0
		fail := func(raw []byte) (map[string]any, error) {
			calls++
			if calls == i {
				return nil, fmt.Errorf("edge %d", i)
			}
			return decode(raw)
		}
		if g, err := layout.VerifyGraph(t.Context(), root, selection, fail); g != nil || err == nil || calls != i {
			t.Fatalf("broken edge %d", i)
		}
	}
	for _, bad := range []approval.Selection{{}, {Descriptor: selection.Descriptor, Bundle: selection.Descriptor}} {
		if g, err := layout.VerifyGraph(t.Context(), root, bad, decode); g != nil || err == nil {
			t.Fatal("invalid selection")
		}
	}
	if g, err := layout.VerifyGraph(t.Context(), root, selection, nil); g != nil || err == nil {
		t.Fatal("decoder missing")
	}
	for _, file := range []string{"oci-layout", "index.json", "blobs/sha256/" + config["digest"].(string)[7:], "blobs/sha256/" + w["digest"].(string)[7:]} {
		name := filepath.Join(dir, file)
		if err := os.Rename(name, name+".held"); err != nil {
			t.Fatal(err)
		}
		if g, err := check(); err == nil || g != nil {
			t.Fatal("missing", file)
		}
		if err := os.Rename(name+".held", name); err != nil {
			t.Fatal(err)
		}
	}
	write("oci-layout", []byte("{}"))
	if g, err := check(); err == nil || g != nil {
		t.Fatal("bad OCI layout")
	}
	write("oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`))
	path := "blobs/sha256/" + workload["digest"].(string)[7:]
	write(path, []byte("changed workload bytes"))
	if graph, err := check(); err == nil || graph != nil {
		t.Fatal("accepted changed graph member on repeated check")
	}
	write(path, []byte("synthetic workload bytes"))
	write("index.json", encode(map[string]any{"schemaVersion": 2, "manifests": []any{d, w, w}}))
	if graph, err := check(); err == nil || graph != nil {
		t.Fatal("accepted incomplete graph")
	}
	write("index.json", encode(map[string]any{"schemaVersion": 2, "manifests": []any{d, w, e}}))
	graph, err = check()
	if err != nil {
		t.Fatal(err)
	}
	graph.Close()
}
