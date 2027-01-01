package release

import (
	"reflect"
	"regexp"
	"slices"
	"strings"
)

type identity struct{ ns, kind, name string }
type reference struct {
	id              identity
	keys            []string
	whole, optional bool
}

var keyRE = regexp.MustCompile("^[-_.A-Za-z0-9]+$")
var refRE = regexp.MustCompile("^(envFrom|valueFrom|[A-Za-z]*[Cc]ertificateRefs?|[A-Za-z]*([Ss]ecret|[Cc]onfigMap)(s|Names?|(Key)?Refs?)?)$")

type claim struct {
	object uintptr
	key    string
}
type reader struct {
	claimed map[claim]bool
	refs    []reference
	kind    string
}

func (r *reader) read(m doc, k string, fallback any) any {
	r.claimed[claim{reflect.ValueOf(m).Pointer(), k}] = true
	return value(m, k, fallback)
}
func (r *reader) check(v any, path string) {
	switch m := v.(type) {
	case []any:
		for _, x := range m {
			r.check(x, path)
		}
	case doc:
		for k, x := range m {
			p := path + "/" + strings.ReplaceAll(k, "/", "~1")
			if literal(r.kind, p) || p == "/metadata/labels" || p == "/metadata/annotations" || ((r.kind == "Secret" || r.kind == "ConfigMap") && slices.Contains([]string{"/data", "/binaryData", "/stringData"}, p)) {
				continue
			}
			if r.kind == "CiliumNetworkPolicy" && strings.HasPrefix(p, "/spec") {
				require(!slices.Contains([]string{"secret", "secrets", "terminatingTLS", "originatingTLS", "envoyConfig"}, k), "unsupported Cilium reference")
			}
			require(!refRE.MatchString(k) || r.claimed[claim{reflect.ValueOf(m).Pointer(), k}], "unsupported reference form")
			r.check(x, p)
		}
	}
}
func (r *reader) add(ns, kind, name string, keys []string, whole bool, optional any) {
	opt, ok := optional.(bool)
	require(ok && dns.MatchString(ns) && dns.MatchString(name), "invalid reference identity")
	for _, k := range keys {
		require(keyRE.MatchString(k), "invalid reference key")
	}
	slices.Sort(keys)
	r.refs = append(r.refs, reference{identity{ns, kind, name}, keys, whole, opt})
}
func (r *reader) one(m doc, extra string, allowed ...string) (string, doc) {
	var name string
	for k := range m {
		if extra != "" && k == extra {
			continue
		}
		require(name == "" && slices.Contains(allowed, k), "unsupported input source")
		name = k
	}
	require(name != "", "missing input source")
	return name, object(r.read(m, name, nil))
}
func (r *reader) secrets(ns string, m doc, key string) {
	for _, ref := range rows(r.read(m, key, []any{})) {
		r.add(ns, "Secret", field(ref, "name"), []string{}, true, false)
	}
}
func (r *reader) pod(ns string, p doc) {
	r.secrets(ns, p, "imagePullSecrets")
	kinds := map[string]string{"secret": "Secret", "secretRef": "Secret", "secretKeyRef": "Secret", "configMap": "ConfigMap", "configMapRef": "ConfigMap", "configMapKeyRef": "ConfigMap"}
	require(has(p, "containers"), "missing containers")
	for _, key := range containers {
		for _, c := range optional(p, key) {
			for _, env := range optional(c, "env") {
				if !has(env, "valueFrom") {
					continue
				}
				k, s := r.one(object(r.read(env, "valueFrom", nil)), "", "secretKeyRef", "configMapKeyRef", "fieldRef", "resourceFieldRef")
				if kinds[k] != "" {
					r.add(ns, kinds[k], field(s, "name"), []string{field(s, "key")}, false, value(s, "optional", false))
				}
			}
			for _, env := range rows(r.read(c, "envFrom", []any{})) {
				k, s := r.one(env, "prefix", "secretRef", "configMapRef")
				r.add(ns, kinds[k], field(s, "name"), []string{}, true, value(s, "optional", false))
			}
		}
	}
	mount := func(k string, s doc, projected bool) {
		if kinds[k] == "" {
			return
		}
		key := "name"
		if k == "secret" && !projected {
			key = "secretName"
			r.read(s, key, nil)
		}
		keys := []string{}
		if s["items"] != nil {
			for _, item := range rows(s["items"]) {
				keys = append(keys, field(item, "key"))
			}
		}
		r.add(ns, kinds[k], field(s, key), keys, len(keys) == 0, value(s, "optional", false))
	}
	for _, v := range optional(p, "volumes") {
		k, s := r.one(v, "name", "secret", "configMap", "projected", "emptyDir", "persistentVolumeClaim", "downwardAPI")
		if k == "projected" {
			for _, item := range rows(s["sources"]) {
				kind, src := r.one(item, "", "secret", "configMap", "downwardAPI", "serviceAccountToken")
				mount(kind, src, true)
			}
		} else {
			mount(k, s, false)
		}
	}
}

func references(ns string, m doc) []reference {
	r := reader{claimed: map[claim]bool{}, kind: field(m, "kind")}
	spec := object(value(m, "spec", doc{}))
	gateway := func(src doc, key, kind string, keys ...string) {
		for _, ref := range rows(r.read(src, key, []any{})) {
			require(value(ref, "group", "") == "" && value(ref, "kind", kind) == kind, "invalid gateway reference")
			dest := ns
			if has(ref, "namespace") {
				dest = field(ref, "namespace")
			}
			r.add(dest, kind, field(ref, "name"), keys, false, false)
		}
	}
	switch field(m, "apiVersion") + "/" + r.kind {
	case "v1/Pod", "apps/v1/Deployment", "apps/v1/DaemonSet", "apps/v1/StatefulSet", "batch/v1/Job":
		r.pod(ns, podSpec(m))
	case "v1/ServiceAccount":
		r.secrets(ns, m, "imagePullSecrets")
		r.secrets(ns, m, "secrets")
	case "v1/ConfigMap", "v1/Secret", "v1/Service", "v1/Namespace", "argoproj.io/v1alpha1/Application", "networking.k8s.io/v1/NetworkPolicy", "rbac.authorization.k8s.io/v1/Role", "rbac.authorization.k8s.io/v1/RoleBinding", "rbac.authorization.k8s.io/v1/ClusterRole", "rbac.authorization.k8s.io/v1/ClusterRoleBinding":
	case "cilium.io/v2/CiliumNetworkPolicy":
		optional(m, "specs")
	case "networking.k8s.io/v1/Ingress":
		require(!has(object(value(spec, "defaultBackend", doc{})), "resource"), "unsupported Ingress backend")
		for _, rule := range optional(spec, "rules") {
			for _, p := range rows(object(rule["http"])["paths"]) {
				require(!has(object(p["backend"]), "resource"), "unsupported Ingress backend")
			}
		}
		for _, tls := range optional(spec, "tls") {
			if has(tls, "secretName") {
				r.read(tls, "secretName", nil)
				r.add(ns, "Secret", field(tls, "secretName"), []string{"tls.crt", "tls.key"}, false, false)
			}
		}
	case "gateway.networking.k8s.io/v1/Gateway":
		require(!has(spec, "infrastructure") && !has(spec, "tls"), "unsupported Gateway")
		for _, l := range rows(spec["listeners"]) {
			tls := object(value(l, "tls", doc{}))
			for k := range tls {
				require(k == "mode" || k == "certificateRefs", "unsupported listener")
			}
			gateway(tls, "certificateRefs", "Secret", "tls.crt", "tls.key")
		}
	case "gateway.networking.k8s.io/v1/BackendTLSPolicy", "gateway.networking.k8s.io/v1alpha3/BackendTLSPolicy":
		validation := object(spec["validation"])
		require(!has(spec, "options"), "unsupported TLS policy")
		for k := range validation {
			require(slices.Contains([]string{"hostname", "caCertificateRefs", "wellKnownCACertificates", "subjectAltNames"}, k), "unsupported TLS validation")
		}
		gateway(validation, "caCertificateRefs", "ConfigMap", "ca.crt")
	case "gateway.networking.k8s.io/v1/HTTPRoute":
		for _, rule := range rows(spec["rules"]) {
			require(len(optional(rule, "filters")) == 0, "unsupported route filter")
			for _, b := range optional(rule, "backendRefs") {
				require(value(b, "kind", "Service") == "Service" && value(b, "group", "") == "" && len(optional(b, "filters")) == 0, "unsupported backend")
			}
		}
	default:
		panic(invalid("unsupported release API or kind"))
	}
	r.check(m, "")
	return r.refs
}
