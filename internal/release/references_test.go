package release

import (
	"strings"
	"testing"
)

// Exercise reference discovery directly so a prior inventory failure cannot
// accidentally satisfy a negative case.
func TestReferenceBoundaries(t *testing.T) {
	const gateway = "gateway.networking.k8s.io/v1/"
	const ingress = "networking.k8s.io/v1/Ingress"
	const cilium = "cilium.io/v2/CiliumNetworkPolicy"
	rows := func(v ...any) []any { return v }
	tls := func(ref doc) doc { return doc{"listeners": rows(doc{"tls": doc{"certificateRefs": rows(ref)}})} }
	vol := func(source doc) doc {
		return doc{"containers": rows(doc{"envFrom": rows(doc{"configMapRef": doc{"name": "config"}})}), "volumes": rows(doc{"name": "mount", "projected": doc{"sources": rows(source)}})}
	}
	for _, tc := range []struct {
		kind        string
		spec        doc
		names, want string
	}{
		{"v1/ServiceAccount", doc{}, "", ""},
		{"v1/Pod", vol(doc{"secret": doc{"name": "mount"}}), "config mount", ""},
		{"v1/Pod", vol(doc{"secret": doc{"name": "mount", "items": rows(doc{"key": "../bad"})}}), "", "invalid reference key"},
		{"v1/Pod", vol(doc{"hostPath": doc{}}), "", "unsupported input source"},
		{cilium, doc{"endpointSelector": doc{}}, "", ""},
		{cilium, doc{"egress": rows(doc{"secret": "hidden"})}, "", "unsupported Cilium reference"},
		{ingress, doc{"rules": rows(doc{"http": doc{"paths": rows(doc{"backend": doc{"service": doc{}}})}}), "tls": rows(doc{}, doc{"secretName": "cert"})}, "cert", ""},
		{ingress, doc{"defaultBackend": doc{"resource": doc{}}}, "", "unsupported Ingress backend"},
		{ingress, doc{"rules": rows(doc{"http": doc{"paths": rows(doc{"backend": doc{"resource": doc{}}})}})}, "", "unsupported Ingress backend"},
		{gateway + "Gateway", tls(doc{"namespace": "other", "name": "tls"}), "tls", ""},
		{gateway + "Gateway", tls(doc{"kind": "ConfigMap", "name": "tls"}), "", "invalid gateway reference"},
		{gateway + "Gateway", doc{"infrastructure": doc{}}, "", "unsupported Gateway"},
		{gateway + "Gateway", doc{"listeners": rows(doc{"tls": doc{"options": doc{}}})}, "", "unsupported listener"},
		{gateway + "BackendTLSPolicy", doc{"validation": doc{"caCertificateRefs": rows(doc{"name": "ca"})}}, "ca", ""},
		{gateway + "BackendTLSPolicy", doc{"validation": doc{"unreviewed": true}}, "", "unsupported TLS validation"},
		{gateway + "BackendTLSPolicy", doc{"validation": doc{}, "options": doc{}}, "", "unsupported TLS policy"},
		{gateway + "HTTPRoute", doc{"rules": rows(doc{"backendRefs": rows(doc{})})}, "", ""},
		{gateway + "HTTPRoute", doc{"rules": rows(doc{"backendRefs": rows(doc{"kind": "Secret"})})}, "", "unsupported backend"},
		{gateway + "HTTPRoute", doc{"rules": rows(doc{"filters": rows(doc{})})}, "", "unsupported route filter"},
		{"v1/Unknown", doc{}, "", "unsupported release API or kind"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			if tc.want != "" {
				defer func() {
					if got := recover(); got != invalid(tc.want) {
						t.Fatalf("expected %q, got %v", tc.want, got)
					}
				}()
			}
			i := strings.LastIndexByte(tc.kind, '/')
			refs := references("test", doc{"apiVersion": tc.kind[:i], "kind": tc.kind[i+1:], "spec": tc.spec})
			var names []string
			for _, r := range refs {
				names = append(names, r.id.name)
			}
			if strings.Join(names, " ") != tc.names {
				t.Errorf("got %v", refs)
			}
		})
	}
}
