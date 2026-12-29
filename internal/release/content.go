package release

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/stanimirivanov/perfeng-deploy/internal/retained"
	"maps"
	"reflect"
	"regexp"
	"strings"
)

type doc = map[string]any
type files = map[string][]byte
type record struct{ row, obj doc }
type invalid string

func (e invalid) Error() string { return string(e) }

// Abort a malformed nested record at the first failed invariant. Only Inspect
// catches these typed schema refusals. Programming errors propagate.
func require(ok bool, reason string) {
	if !ok {
		panic(invalid(reason))
	}
}
func object(v any) doc         { m, ok := v.(doc); require(ok, "expected release object"); return m }
func has(m doc, k string) bool { _, ok := m[k]; return ok }
func value(m doc, k string, fallback any) any {
	if v, ok := m[k]; ok {
		return v
	}
	return fallback
}
func field(m doc, k string) string {
	s, ok := m[k].(string)
	require(ok && strings.TrimSpace(s) != "", "missing release field "+k)
	return s
}
func list(v any) []any { a, ok := v.([]any); require(ok, "expected release array"); return a }
func rows(v any) []doc {
	var result []doc
	for _, r := range list(v) {
		result = append(result, object(r))
	}
	return result
}
func optional(m doc, k string) []doc { return rows(value(m, k, []any{})) }
func decode(b []byte) doc {
	m, err := retained.Decode(b)
	if err != nil {
		panic(invalid(err.Error()))
	}
	return m
}
func digest(b []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(b)) }
func encode(v any) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	require(e.Encode(v) == nil, "invalid release encoding")
	return b.Bytes()
}

var dns = regexp.MustCompile("^[a-z0-9]([-.a-z0-9]*[a-z0-9])?$")
var revision = regexp.MustCompile("^[0-9a-f]{40}$")

const project = "perfeng-checkout-439"
const repo = "oci://ghcr.io/stanimirivanov/perfeng-deploy/argo"

func resource(raw []byte) doc {
	m := decode(raw)
	kind := field(m, "kind")
	field(m, "apiVersion")
	meta := object(m["metadata"])
	if has(meta, "name") {
		field(meta, "name")
	} else {
		field(meta, "generateName")
	}
	require(!strings.HasSuffix(kind, "List") && kind != "AppProject", "unsupported release resource")
	if kind == "Secret" {
		for _, k := range []string{"data", "stringData"} {
			require(len(object(value(m, k, doc{}))) == 0, "private Secret content")
		}
	}
	for k := range object(value(meta, "annotations", doc{})) {
		require(!strings.HasPrefix(k, "helm.sh/hook") && !strings.HasPrefix(k, "argocd.argoproj.io/hook") && k != "kubectl.kubernetes.io/last-applied-configuration", "unsupported resource annotation")
	}
	return m
}
func application(m doc, namespace, rev, path string) {
	spec := object(m["spec"])
	meta := object(m["metadata"])
	require(namespace != "" && m["apiVersion"] == "argoproj.io/v1alpha1" && m["kind"] == "Application" && meta["namespace"] == "argocd" && spec["project"] == project && !has(m, "operation") && !has(spec, "sources"), "unexpected Application")
	require(reflect.DeepEqual(spec["destination"], doc{"server": "https://kubernetes.default.svc", "namespace": namespace}) && reflect.DeepEqual(spec["source"], doc{"repoURL": repo, "targetRevision": rev, "path": path}), "Application destination or source mismatch")
	if auto := object(value(spec, "syncPolicy", doc{}))["automated"]; auto != nil {
		require(object(auto)["enabled"] == false, "automatic sync refused")
	}
}

type source struct{ name, revision, ns, stage string }

func indexed(index, root doc, layers map[string]files, w, e string, order map[string]int) []record {
	namespaces := map[string]string{}
	sources := map[source]bool{}
	for _, a := range rows(index["applications"]) {
		s := source{field(a, "name"), field(a, "revision"), field(a, "namespace"), field(a, "stage")}
		field(a, "repository")
		field(a, "source")
		require(order[s.stage] > 0 && dns.MatchString(s.name) && revision.MatchString(s.revision) && (namespaces[s.name] == "" || namespaces[s.name] == s.ns), "invalid Application selection")
		sources[s] = true
		namespaces[s.name] = s.ns
	}
	rootName := field(object(root["metadata"]), "name")
	application(root, namespaces[rootName], e, "root")
	children, workloads := map[string]bool{}, map[string]bool{}
	seen := map[[4]string]bool{}
	var records []record
	for i, r := range rows(index["members"]) {
		app, artifact := field(r, "application"), field(r, "artifact")
		ns, rev, stage := field(r, "namespace"), field(r, "revision"), field(r, "stage")
		base := map[string]string{"workload": "apps/" + app, "enrollment": "root", "installer": "preparation"}[artifact]
		path := fmt.Sprintf("%s/%04d.json", base, i)
		b, ok := layers[artifact][path]
		require(ok && r["path"] == path && r["digest"] == digest(b), "indexed resource mismatch")
		delete(layers[artifact], path)
		m := resource(b)
		meta := object(m["metadata"])
		kind := field(m, "kind")
		records = append(records, record{r, m})
		if artifact == "installer" {
			require(r["owner"] == "installer" && (kind == "Job" || kind == "ConfigMap") && app == "named-preparation" && rev == index["deployRevision"] && order[stage] > 0 && meta["namespace"] == ns, "invalid installer resource")
			continue
		}
		require(r["owner"] == "argo" && sources[source{app, rev, ns, stage}], "unselected Argo source")
		name := field(meta, "name")
		if artifact == "workload" {
			require(app != rootName && kind != "Application", "nested workload Application")
			workloads[app] = true
		} else {
			require(app == rootName && (kind == "Namespace" || kind == "Application"), "invalid enrollment resource")
			if kind == "Application" {
				require(name != rootName && !children[name], "duplicate child Application")
				children[name] = true
				application(m, namespaces[name], w, "apps/"+name)
			}
		}
		if has(meta, "namespace") {
			ns = field(meta, "namespace")
		}
		group, _, _ := strings.Cut(field(m, "apiVersion"), "/")
		id := [4]string{group, kind, ns, name}
		require(!seen[id], "duplicate resource")
		seen[id] = true
	}
	for _, remaining := range layers {
		require(len(remaining) == 0, "unindexed resource")
	}
	require(len(children) > 0 && len(children) == len(namespaces)-1 && maps.Equal(children, workloads), "incomplete Application graph")
	return records
}

// Inspect compares the complete resource graph and both derived inventories.
// Its inputs are private snapshots. No file is reread from the session.
func Inspect(installer, workload, enrollment files, capabilities any, w, e string) (index doc, err error) {
	defer func() {
		if v := recover(); v != nil {
			if refusal, ok := v.(invalid); ok {
				index = nil
				err = refusal
			} else {
				panic(v)
			}
		}
	}()
	installer = maps.Clone(installer)
	take := func(k string) []byte {
		b, ok := installer[k]
		require(ok, "missing "+k)
		delete(installer, k)
		return b
	}
	payload := take("payload.json")
	index = decode(payload)
	require(bytes.Equal(encode(index), payload) && index["enrollmentProject"] == project && revision.MatchString(field(index, "deployRevision")), "invalid payload index")
	require(reflect.DeepEqual(object(index["target"])["apiVersions"], list(capabilities)), "target capability mismatch")
	order := map[string]int{}
	for i, v := range list(index["stages"]) {
		s, ok := v.(string)
		require(ok && s != "" && order[s] == 0, "invalid stage")
		order[s] = i + 1
	}
	root := resource(take("root.json"))
	delivery := decode(take("delivery.json"))
	handoff, bom := take("handoff.json"), take("sbom.json")
	records := indexed(index, root, map[string]files{"installer": installer, "workload": maps.Clone(workload), "enrollment": maps.Clone(enrollment)}, w, e, order)
	records = expand(records, object(index["runtimeTemplates"]))
	require(bytes.Equal(handoff, encode(inventory(index, delivery, records, order))), "retained handoff mismatch")
	require(bytes.Equal(bom, encode(sbom(index, records))), "retained SBOM mismatch")
	return index, nil
}
