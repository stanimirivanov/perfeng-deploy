package release

import (
	"regexp"
	"strings"
)

// Only known literal maps can contain reference-shaped keys without
// creating a delivery obligation. Paths omit array indices.
var literalPaths = map[string]*regexp.Regexp{
	"NetworkPolicy":       regexp.MustCompile(`^/spec/(podSelector|(ingress/from|egress/to)/(namespaceSelector|podSelector))/matchLabels$`),
	"Gateway":             regexp.MustCompile(`^/spec/listeners/allowedRoutes/namespaces/selector/matchLabels$`),
	"Application":         regexp.MustCompile(`^/spec/(sources?/(helm/valuesObject|kustomize/common(Labels|Annotations))|syncPolicy/managedNamespaceMetadata/(labels|annotations))$`),
	"CiliumNetworkPolicy": regexp.MustCompile(`^/specs?/((endpointSelector|nodeSelector)/matchLabels|egress(Deny)?/toServices/k8sServiceSelector/selector/matchLabels|(ingress(Deny)?/from|egress(Deny)?/to)(((Endpoints|Nodes|Requires)|CIDRSet/cidrGroupSelector)/matchLabels|Groups/aws/labels))$`),
	"Service":             regexp.MustCompile(`^/spec/selector$`),
}
var podLiteral = regexp.MustCompile(`^/(nodeSelector|overhead|topologySpreadConstraints/labelSelector/matchLabels|((containers|initContainers|ephemeralContainers)/)?resources/(requests|limits)|affinity/pod(Anti)?Affinity/(requiredDuringSchedulingIgnoredDuringExecution|preferredDuringSchedulingIgnoredDuringExecution/podAffinityTerm)/(labelSelector|namespaceSelector)/matchLabels)$`)
var templateLiteral = regexp.MustCompile(`^/spec/(selector/matchLabels|template/metadata/(annotations|labels))$`)
var claimLiteral = regexp.MustCompile(`^/spec/volumeClaimTemplates/(metadata/(annotations|labels)|spec/selector/matchLabels)$`)

func literal(kind, path string) bool {
	if re := literalPaths[kind]; re != nil {
		return re.MatchString(path)
	}
	switch kind {
	case "Pod":
		rest, ok := strings.CutPrefix(path, "/spec/")
		return ok && podLiteral.MatchString("/"+rest)
	case "StatefulSet", "Job", "Deployment", "DaemonSet":
		rest, ok := strings.CutPrefix(path, "/spec/template/spec")
		return templateLiteral.MatchString(path) || kind == "StatefulSet" && claimLiteral.MatchString(path) || ok && podLiteral.MatchString(rest)
	}
	return false
}
