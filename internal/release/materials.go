package release

import (
	"go.yaml.in/yaml/v2"
	"io"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
)

func podSpec(m doc) doc {
	switch m["kind"] {
	case "Pod":
		return object(m["spec"])
	case "Deployment", "StatefulSet", "DaemonSet", "Job":
		return object(object(object(m["spec"])["template"])["spec"])
	}
	return nil
}
func namespace(r record) string {
	meta := object(r.obj["metadata"])
	if has(meta, "namespace") {
		return field(meta, "namespace")
	}
	return field(r.row, "namespace")
}

func expand(records []record, p doc) []record {
	for _, k := range []string{"deployment", "volume", "pathPrefix", "namespaceEnv"} {
		field(p, k)
	}
	cms := map[[2]string]record{}
	for _, r := range records {
		if r.obj["kind"] == "ConfigMap" {
			cms[[2]string{namespace(r), field(object(r.obj["metadata"]), "name")}] = r
		}
	}
	for _, r := range records {
		if r.obj["kind"] != "Deployment" || object(r.obj["metadata"])["name"] != p["deployment"] {
			continue
		}
		pod := podSpec(r.obj)
		var ns string
		var volume doc
		for _, c := range rows(pod["containers"]) {
			for _, env := range optional(c, "env") {
				if env["name"] == p["namespaceEnv"] {
					require(ns == "", "ambiguous runtime namespace")
					ns = field(env, "value")
				}
			}
		}
		for _, v := range rows(pod["volumes"]) {
			if v["name"] == p["volume"] {
				require(volume == nil, "ambiguous runtime volume")
				volume = object(v["configMap"])
			}
		}
		cm, ok := cms[[2]string{namespace(r), field(volume, "name")}]
		require(ns != "" && ok, "missing runtime mount")
		for _, item := range rows(volume["items"]) {
			name := field(item, "path")
			if !strings.HasPrefix(name, field(p, "pathPrefix")) {
				continue
			}
			raw := field(object(cm.obj["data"]), field(item, "key"))
			var job doc
			decoder := yaml.NewDecoder(strings.NewReader(raw))
			decoder.SetStrict(true)
			require(decoder.Decode(&job) == nil && decoder.Decode(new(any)) == io.EOF, "invalid runtime template")
			job = object(normalize(job))
			require(job["apiVersion"] == "batch/v1" && job["kind"] == "Job", "unsupported runtime template")
			object(job["metadata"])["generateName"] = "registry-" + strings.TrimSuffix(path.Base(name), path.Ext(name)) + "-"
			records = append(records, record{doc{"application": r.row["application"], "revision": cm.row["revision"], "stage": "run", "namespace": ns}, job})
		}
	}
	return records
}
func normalize(v any) any {
	switch m := v.(type) {
	case map[any]any:
		out := doc{}
		for k, x := range m {
			s, ok := k.(string)
			require(ok, "invalid runtime template key")
			out[s] = normalize(x)
		}
		return out
	case doc:
		for k, x := range m {
			m[k] = normalize(x)
		}
	case []any:
		for k, x := range m {
			m[k] = normalize(x)
		}
	}
	return v
}

var imageRE = regexp.MustCompile("^.+@sha256:[a-f0-9]{64}$")
var bomRE = regexp.MustCompile("^oci://ghcr[.]io/[a-z0-9._/-]+@sha256:[a-f0-9]{64}$")
var containers = []string{"containers", "initContainers", "ephemeralContainers"}

func sbom(index doc, records []record) doc {
	components := map[string]doc{}
	for _, a := range rows(index["applications"]) {
		id := field(a, "repository") + "@" + field(a, "revision") + ":" + field(a, "source")
		components[id] = doc{"type": "application", "bom-ref": id, "name": a["source"], "version": a["revision"], "externalReferences": []doc{{"type": "vcs", "url": a["repository"]}}}
	}
	add := func(kind, id, name, sum string) {
		components[id] = doc{"type": kind, "bom-ref": id, "name": name, "hashes": []doc{{"alg": "SHA-256", "content": sum}}}
	}
	for _, r := range records {
		for _, k := range containers {
			for _, c := range optional(podSpec(r.obj), k) {
				image := field(c, "image")
				require(imageRE.MatchString(image), "unbound image")
				add("container", image, image[:len(image)-72], image[len(image)-64:])
			}
		}
		if r.row["artifact"] == "installer" {
			name := field(r.row, "path")
			add("file", name, name, field(r.row, "digest")[7:])
		}
	}
	for k, v := range object(value(index, "componentSboms", doc{})) {
		ref, ok := v.(string)
		c := components[k]
		require(ok && c != nil && bomRE.MatchString(ref), "unbound component SBOM")
		refs, _ := c["externalReferences"].([]doc)
		c["externalReferences"] = append(refs, doc{"type": "bom", "url": ref})
	}
	ordered := []doc{}
	for _, k := range slices.Sorted(maps.Keys(components)) {
		ordered = append(ordered, components[k])
	}
	return doc{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": ordered}
}
