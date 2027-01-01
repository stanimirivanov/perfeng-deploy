package release

import (
	"maps"
	"os"
	"strings"
	"testing"
)

func refused(t *testing.T, reason string, fn func()) {
	t.Helper()
	t.Run(reason, func(t *testing.T) {
		defer func() {
			if got := recover(); got != invalid(reason) {
				t.Errorf("want %q got %v", reason, got)
			}
		}()
		fn()
	})
}

func TestReleaseGuards(t *testing.T) {
	if _, err := Layer(strings.NewReader("uncompressed")); err == nil {
		t.Fatal("uncompressed archive")
	}
	refused(t, "expected release object", func() { object(1) })
	refused(t, "expected release array", func() { list(1) })
	refused(t, "missing release field name", func() { field(doc{}, "name") })
	refused(t, "invalid release encoding", func() { encode(make(chan int)) })
	refused(t, "invalid runtime template key", func() { normalize(map[any]any{1: "x"}) })
	normalize([]any{doc{"test": 1}})
	secret := doc{"apiVersion": "v1", "kind": "Secret", "metadata": doc{"name": "opaque"}}
	resource(encode(secret))
	for _, key := range []string{"data", "stringData"} {
		m := maps.Clone(secret)
		m[key] = doc{"test": "canary"}
		refused(t, "private Secret content", func() { resource(encode(m)) })
	}
	secret["metadata"] = doc{"name": "x", "annotations": doc{"helm.sh/hook": "install"}}
	refused(t, "unsupported resource annotation", func() { resource(encode(secret)) })
	secret["kind"] = "List"
	refused(t, "unsupported release resource", func() { resource(encode(secret)) })
	spec := doc{"project": project, "destination": doc{"server": "https://kubernetes.default.svc", "namespace": "test"}, "source": doc{"repoURL": repo, "targetRevision": "rev", "path": "root"}}
	app := doc{"apiVersion": "argoproj.io/v1alpha1", "kind": "Application", "metadata": doc{"namespace": "argocd"}, "spec": spec}
	auto := doc{"enabled": false}
	spec["syncPolicy"] = doc{"automated": auto}
	application(app, "test", "rev", "root")
	auto["enabled"] = true
	refused(t, "automatic sync refused", func() { application(app, "test", "rev", "root") })
	app["operation"] = doc{}
	refused(t, "unexpected Application", func() { application(app, "test", "rev", "root") })
	refused(t, "invalid reference identity", func() {
		references("ns", doc{"apiVersion": "v1", "kind": "ServiceAccount", "secrets": []any{doc{"name": "BAD"}}})
	})
	pod := doc{"apiVersion": "v1", "kind": "Pod", "spec": doc{}}
	refused(t, "missing input source", func() { new(reader).one(doc{}, "name", "secret") })
	refused(t, "missing containers", func() { references("ns", pod) })
	pod["spec"] = doc{"containers": []any{doc{"image": "image:latest", "env": []any{doc{"valueFrom": doc{"fieldRef": doc{}}}}}}}
	references("ns", pod)
	index := doc{"applications": []any{}}
	refused(t, "unbound image", func() { sbom(index, []record{{doc{}, pod}}) })
	index["componentSboms"] = doc{"unknown": "latest"}
	refused(t, "unbound component SBOM", func() { sbom(index, nil) })
	index["applications"] = []any{doc{"repository": "x", "revision": "rev", "source": "app"}}
	index["componentSboms"] = doc{"x@rev:app": "oci://ghcr.io/a/b@sha256:" + strings.Repeat("a", 64)}
	sbom(index, nil)
	if _, err := Inspect(nil, nil, nil, nil, "", ""); err == nil {
		t.Fatal("empty selection")
	}
}

func TestRuntimeGuards(t *testing.T) {
	profile := doc{"deployment": "worker", "volume": "inputs", "pathPrefix": "jobs/", "namespaceEnv": "NS"}
	env := doc{"name": "NS", "value": "ns"}
	c := doc{"env": []any{env}}
	volume := doc{"name": "inputs", "configMap": doc{"name": "templates", "items": []any{doc{"path": "ignored"}, doc{"path": "jobs/x", "key": "job"}}}}
	pod := doc{"containers": []any{c}, "volumes": []any{volume}}
	deploy := record{doc{"namespace": "ns"}, doc{"kind": "Deployment", "metadata": doc{"name": "worker"}, "spec": doc{"template": doc{"spec": pod}}}}
	cm := record{doc{"namespace": "ns"}, doc{"kind": "ConfigMap", "metadata": doc{"name": "templates"}, "data": doc{"job": "apiVersion: v1\nkind: Pod"}}}
	check := func() { expand([]record{cm, deploy}, profile) }
	refused(t, "unsupported runtime template", check)
	refused(t, "missing runtime mount", func() { expand([]record{deploy}, profile) })
	pod["volumes"] = []any{volume, volume}
	refused(t, "ambiguous runtime volume", check)
	c["env"] = []any{env, env}
	refused(t, "ambiguous runtime namespace", check)
}

func TestInventoryGuards(t *testing.T) {
	order := map[string]int{"provision": 1, "run": 2}
	id := doc{"namespace": "ns", "kind": "Secret", "name": "token", "application": "app", "revision": "rev", "role": "reader", "procedure": "supply"}
	delivery := doc{"inputs": []any{id, id}}
	check := func(rs ...record) { inventory(doc{}, delivery, rs, order) }
	refused(t, "duplicate input", func() { check() })
	delivery["inputs"] = []any{id}
	delivery["contracts"] = []any{id, id}
	refused(t, "duplicate contract", func() { check() })
	delete(delivery, "contracts")
	row := doc{"application": "app", "revision": "rev", "namespace": "ns", "stage": "run"}
	makeRecord := func(meta doc) record { return record{row, doc{"apiVersion": "v1", "kind": "Secret", "metadata": meta}} }
	good := makeRecord(doc{"name": "token"})
	for reason, meta := range map[string]doc{
		"invalid resource name": {"name": "BAD"}, "invalid generated name": {"generateName": "BAD"},
		"unknown namespace or stage": {"name": "token", "namespace": "BAD"},
		"invalid sync wave":          {"name": "token", "annotations": doc{"argocd.argoproj.io/sync-wave": "bad"}},
		"ambiguous producer":         {"generateName": "test-"},
	} {
		refused(t, reason, func() { check(makeRecord(meta)) })
	}
	refused(t, "duplicate selected producer", func() { check(good, good) })
	user := record{row, doc{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": doc{"name": "reader"}, "secrets": []any{doc{"name": "token"}}}}
	id["source"] = "unsupported"
	refused(t, "invalid input source", func() { check(user) })
	delete(id, "source")
	id["producer"] = doc{"application": "app", "revision": "rev", "kind": "Service", "name": "provider", "namespace": "ns"}
	refused(t, "invalid controller binding", func() { check(user) })
	provider := record{maps.Clone(row), doc{"kind": "Service", "apiVersion": "v1", "metadata": doc{"name": "provider"}}}
	provider.row["stage"] = "provision"
	id["readiness"] = "ready"
	check(provider, user)
	delivery["contracts"] = []any{id}
	id["keys"] = []any{}
	refused(t, "missing component contract", func() { check(user) })
	id["keys"] = []any{"../bad"}
	refused(t, "invalid contract key", func() { check(user) })
	refused(t, "missing producer key", func() {
		external([]use{{0, doc{"stage": "run", "keys": []string{"absent"}}}}, producer{app: "app", stage: "provision"}, order)
	})
}

func TestIndexedGuards(t *testing.T) {
	layer := func(id string) files {
		f, err := os.Open("../../tests/fixtures/installer-provenance/layout/blobs/sha256/" + id)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		m, err := Layer(f)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	const w = "sha256:ee81427d876d9dc5d5323fd248e0d20a3d47725983563e5ae649762d180fbb7b"
	const e = "sha256:ce5e7a8cda845a373d5391502322ad9cd62becc3654e624892cddbfb3b0beabd"
	for _, reason := range []string{"invalid stage", "invalid Application selection", "invalid installer resource", "unselected Argo source", "nested workload Application", "invalid enrollment resource", "duplicate child Application", "duplicate resource", "incomplete Application graph"} {
		installer := layer("40a6ddc98d4074666ac806013865e1c39b09424df69702497d37342b90b3c844")
		workload := layer("4de041a454960d6c6409c31cc87143a63e347e8bf23ffd9545f29423e363209b")
		enrollment := layer("c46d56e8e43a7b829299730f9e1803e4242d00b8376da1e15eff250975f6a1ff")
		payload := decode(installer["payload.json"])
		entries := rows(payload["members"])
		replace := func(i int, group files, b []byte) {
			group[field(entries[i], "path")] = b
			entries[i]["digest"] = digest(b)
		}
		switch reason {
		case "invalid stage":
			payload["stages"] = []any{"root", "root"}
		case "invalid Application selection":
			rows(payload["applications"])[0]["stage"] = "unknown"
		case "invalid installer resource":
			entries[len(entries)-1]["owner"] = "argo"
		case "unselected Argo source":
			entries[0]["revision"] = "wrong"
		case "nested workload Application":
			replace(1, workload, enrollment["root/0000.json"])
		case "invalid enrollment resource":
			replace(0, enrollment, workload["apps/service/0001.json"])
		case "duplicate child Application":
			replace(2, enrollment, enrollment["root/0000.json"])
		case "duplicate resource":
			duplicate := maps.Clone(entries[1])
			duplicate["path"] = "apps/service/0013.json"
			payload["members"] = append(list(payload["members"]), duplicate)
			workload["apps/service/0013.json"] = workload["apps/service/0001.json"]
		case "incomplete Application graph":
			a := maps.Clone(rows(payload["applications"])[0])
			a["name"] = "unbound"
			payload["applications"] = append(list(payload["applications"]), a)
		}
		installer["payload.json"] = encode(payload)
		if _, err := Inspect(installer, workload, enrollment, []any{"v1"}, w, e); err != invalid(reason) {
			t.Errorf("want %s, got %v", reason, err)
		}
	}
}
