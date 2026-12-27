// Package provenance checks Perfeng's independently selected build evidence.
package provenance

import (
	"encoding/base64"
	"errors"
	"reflect"
	"regexp"
	"sort"
	"strings"

	"github.com/stanimirivanov/perfeng-deploy/internal/approval"
)

const fixtureBuilder = "https://github.com/stanimirivanov/perfeng-deploy/.github/workflows/qualify-candidate.yml@refs/heads/main"
const source = "https://github.com/stanimirivanov/perfeng-deploy.git"
const buildType = "https://github.com/stanimirivanov/perfeng-deploy/release/v2"

var revisionPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
var digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// CheckClaims reproduces the selected SLSA predicate before cryptographic
// verification. A successful claim check is not independent proof of signature,
// transparency log inclusion or enrollment trust.
func CheckClaims(bundle, index map[string]any, selected approval.Selection, decode approval.DecodeObject) error {
	if decode == nil {
		return errors.New("strict provenance decoder unavailable")
	}
	material, _ := bundle["verificationMaterial"].(map[string]any)
	entries, ok := material["tlogEntries"].([]any)
	if !ok || len(entries) != 1 {
		return errors.New("missing inclusion evidence")
	}
	entry, _ := entries[0].(map[string]any)
	inclusion, _ := entry["inclusionProof"].(map[string]any)
	checkpoint, _ := inclusion["checkpoint"].(map[string]any)
	if text(checkpoint, "envelope") == "" {
		return errors.New("missing signed checkpoint")
	}
	envelope, ok := bundle["dsseEnvelope"].(map[string]any)
	if !ok || envelope["payloadType"] != "application/vnd.in-toto+json" {
		return errors.New("invalid provenance envelope")
	}
	payload := text(envelope, "payload")
	if payload == "" || strings.ContainsAny(payload, "\r\n") {
		return errors.New("invalid provenance payload")
	}
	raw, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		return errors.New("invalid provenance payload")
	}
	statement, err := decode(raw)
	if err != nil {
		return err
	}
	if statement["_type"] != "https://in-toto.io/Statement/v1" || statement["predicateType"] != "https://slsa.dev/provenance/v1" {
		return errors.New("wrong statement type")
	}
	pkg, digest, ok := strings.Cut(selected.Descriptor, "@")
	if !ok || pkg == "" || !digestPattern.MatchString(digest) {
		return errors.New("invalid selected provenance subject")
	}
	subject := []any{map[string]any{"name": pkg, "digest": map[string]any{"sha256": digest[7:]}}}
	if !reflect.DeepEqual(statement["subject"], subject) {
		return errors.New("wrong provenance subject")
	}
	predicate, err := expectedPredicate(index, selected.Signer)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(statement["predicate"], predicate) {
		return errors.New("wrong builder or release materials")
	}
	return nil
}

type revision struct{ uri, commit string }

func expectedPredicate(index map[string]any, signer string) (map[string]any, error) {
	deploy := text(index, "deployRevision")
	apps, ok := index["applications"].([]any)
	target, targetOK := index["target"].(map[string]any)
	if !ok || !targetOK || !revisionPattern.MatchString(deploy) || signer == "" {
		return nil, errors.New("invalid selected build index")
	}
	unique := map[revision]bool{{source, deploy}: true}
	for _, app := range apps {
		obj, ok := app.(map[string]any)
		repo, rev := text(obj, "repository"), text(obj, "revision")
		if !ok || repo == "" || !revisionPattern.MatchString(rev) {
			return nil, errors.New("invalid selected source revision")
		}
		unique[revision{repo, rev}] = true
	}
	revisions := make([]revision, 0, len(unique))
	for item := range unique {
		revisions = append(revisions, item)
	}
	sort.Slice(revisions, func(i, j int) bool {
		if revisions[i].uri == revisions[j].uri {
			return revisions[i].commit < revisions[j].commit
		}
		return revisions[i].uri < revisions[j].uri
	})
	materials := make([]any, 0, len(revisions)+2)
	for _, item := range revisions {
		materials = append(materials, material(item.uri, "gitCommit", item.commit))
	}
	kind := buildType
	if signer == fixtureBuilder {
		// These URIs identify historical qualification inputs in signed records.
		// They are evidence strings and are never executed by the Go candidate.
		kind += "/qualification-fixture"
		materials = append(materials,
			material("https://github.com/stanimirivanov/perfeng-deploy/blob/"+deploy+"/qualification/input.json", "sha256", "8640e3fd2a399295da15cbe072e0a259548fab41d4b5efc34c7ade0eba915a4f"),
			material("https://github.com/astral-sh/python-build-standalone/releases/download/20260929/cpython-3.12.14%2B20260929-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz", "sha256", "ef605200f8174e87ecfc308e52a88127543f85dd5c940dc5e92cab244b98a003"))
	} else {
		materials = append(materials,
			material("https://dl.k8s.io/release/v1.35.0/bin/linux/amd64/kubectl", "sha256", "a2e984a18a0c063279d692533031c1eff93a262afcc0afdc517375432d060989"),
			material("https://get.helm.sh/helm-v4.1.4-linux-amd64.tar.gz", "sha256", "70b2c30a19da4db264dfd68c8a3664e05093a361cefd89572ffb36f8abfa3d09"))
	}
	return map[string]any{"buildDefinition": map[string]any{"buildType": kind, "externalParameters": map[string]any{"target": target}, "internalParameters": map[string]any{}, "resolvedDependencies": materials}, "runDetails": map[string]any{"builder": map[string]any{"id": signer}}}, nil
}

func material(uri, kind, value string) map[string]any {
	return map[string]any{"uri": uri, "digest": map[string]any{kind: value}}
}
func text(obj map[string]any, key string) string { s, _ := obj[key].(string); return s }
