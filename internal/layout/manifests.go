package layout

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const (
	manifestType = "application/vnd.oci.image.manifest.v1+json"
	emptyType    = "application/vnd.oci.empty.v1+json"
	configType   = "application/vnd.perfeng.release.config.v2+json"
	layerType    = "application/vnd.oci.image.layer.v1.tar+gzip"
	bundleType   = "application/vnd.dev.sigstore.bundle.v0.3+json"
)

// Object is the exact digest and length named by an OCI descriptor.
type Object struct {
	Digest string
	Size   int64
}

// Manifest describes the supported single-layer OCI manifest. The subject is
// supplied separately by the approved release for detached proof manifests.
type Manifest struct{ Config, Layer Object }

// ParseManifest checks the exact Perfeng media types and allowed fields from a
// strictly decoded manifest object. It does not authenticate the object's bytes.
func ParseManifest(doc map[string]any, kind string, subject *Object) (Manifest, error) {
	var config, layer, artifact string
	switch kind {
	case "release":
		config, layer, artifact = configType, layerType, configType
	case "argo":
		config, layer, artifact = emptyType, layerType, emptyType
	case "proof":
		config, layer, artifact = emptyType, bundleType, bundleType
	default:
		return Manifest{}, errors.New("unsupported OCI manifest kind")
	}
	if (kind == "proof") != (subject != nil) || integer(doc["schemaVersion"]) != 2 || doc["mediaType"] != manifestType || !subset(doc, "schemaVersion", "mediaType", "config", "layers", "annotations", "artifactType", "subject") {
		return Manifest{}, errors.New("unsupported OCI manifest")
	}
	if value, exists := doc["artifactType"]; exists && value != artifact {
		return Manifest{}, errors.New("unexpected artifact type")
	}
	if subject != nil {
		actual, err := descriptor(doc["subject"], manifestType, "")
		if err != nil || actual != *subject || doc["artifactType"] != bundleType {
			return Manifest{}, errors.New("provenance subject or type mismatch")
		}
	} else if _, exists := doc["subject"]; exists {
		return Manifest{}, errors.New("unexpected OCI subject")
	}
	configArtifact := ""
	if subject != nil {
		configArtifact = bundleType
	}
	conf, err := descriptor(doc["config"], config, configArtifact)
	if err != nil {
		return Manifest{}, err
	}
	layers, ok := doc["layers"].([]any)
	if !ok || len(layers) != 1 {
		return Manifest{}, errors.New("expected one OCI layer")
	}
	content, err := descriptor(layers[0], layer, "")
	if err != nil {
		return Manifest{}, err
	}
	return Manifest{Config: conf, Layer: content}, nil
}

// ParseChildren binds the two release graph edges to the installed Argo package.
func ParseChildren(doc map[string]any, argoPackage string) (workload, enrollment string, err error) {
	if len(doc) != 4 || !subset(doc, "format", "targetCapabilities", "workload", "enrollment") || doc["format"] != "perfeng.release.v2" || !stringsList(doc["targetCapabilities"]) {
		return "", "", errors.New("unsupported release config")
	}
	w, err := reference(doc["workload"], argoPackage)
	if err != nil {
		return "", "", err
	}
	e, err := reference(doc["enrollment"], argoPackage)
	if err != nil {
		return "", "", err
	}
	if w == e {
		return "", "", errors.New("incomplete Argo release selection")
	}
	return w, e, nil
}

// CheckIndex compares the retained index against the separately selected roots.
func CheckIndex(doc map[string]any, expected []Object) error {
	entries, ok := doc["manifests"].([]any)
	if !ok || integer(doc["schemaVersion"]) != 2 || len(entries) != len(expected) {
		return errors.New("invalid OCI layout index")
	}
	wanted := make(map[Object]bool, len(expected))
	for _, obj := range expected {
		wanted[obj] = true
	}
	if len(wanted) != len(expected) {
		return errors.New("duplicate selected OCI root")
	}
	for _, entry := range entries {
		obj, err := descriptor(entry, manifestType, "")
		if err != nil || !wanted[obj] {
			return errors.New("layout index differs from selected digest")
		}
		delete(wanted, obj)
	}
	return nil
}

func descriptor(value any, media, artifact string) (Object, error) {
	obj, ok := value.(map[string]any)
	if !ok || obj["mediaType"] != media || !subset(obj, "digest", "mediaType", "size", "annotations", "artifactType") {
		return Object{}, errors.New("unsupported OCI descriptor")
	}
	if value, exists := obj["artifactType"]; exists && (artifact == "" || value != artifact) {
		return Object{}, errors.New("unsupported OCI descriptor artifact type")
	}
	digest, _ := obj["digest"].(string)
	size := integer(obj["size"])
	if !digestPattern.MatchString(digest) || size < 0 {
		return Object{}, errors.New("invalid OCI descriptor")
	}
	return Object{Digest: digest, Size: size}, nil
}

func integer(value any) int64 {
	num, ok := value.(json.Number)
	if !ok {
		return -1
	}
	result, err := num.Int64()
	if err != nil {
		return -1
	}
	return result
}

func subset(doc map[string]any, allowed ...string) bool {
	for key := range doc {
		found := false
		for _, name := range allowed {
			if key == name {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func stringsList(value any) bool {
	list, ok := value.([]any)
	if !ok {
		return false
	}
	for _, item := range list {
		if text, ok := item.(string); !ok || text == "" {
			return false
		}
	}
	return true
}

func reference(value any, pkg string) (string, error) {
	ref, ok := value.(string)
	if !ok {
		return "", errors.New("invalid OCI reference")
	}
	digest, ok := strings.CutPrefix(ref, pkg+"@")
	if !ok || !digestPattern.MatchString(digest) {
		return "", fmt.Errorf("reference outside selected package or missing digest")
	}
	return digest, nil
}

// ParseAcquiredArgo applies the explicit type requirement only to new
// acquisitions. Historical retained manifests can omit the top-level type.
func ParseAcquiredArgo(doc map[string]any) (Manifest, error) {
	if doc["artifactType"] != emptyType {
		return Manifest{}, errors.New("missing or inconsistent Argo artifact type")
	}
	return ParseManifest(doc, "argo", nil)
}
