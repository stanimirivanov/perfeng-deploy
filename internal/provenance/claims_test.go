package provenance_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/stanimirivanov/perfeng-deploy/internal/approval"
	"github.com/stanimirivanov/perfeng-deploy/internal/provenance"
)

func TestIndependentProofClaims(t *testing.T) {
	digest := strings.Repeat("a", 64)
	revision := strings.Repeat("b", 40)
	ref := "ghcr.io/stanimirivanov/perfeng-deploy/releases@sha256:" + digest
	signer := "https://github.com/stanimirivanov/perfeng-deploy/.github/workflows/publish.yml@refs/heads/main"
	index := map[string]any{"deployRevision": revision, "applications": []any{}, "target": map[string]any{"apiVersions": []any{"v1"}}}
	decode := func(raw []byte) (map[string]any, error) {
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		var doc map[string]any
		err := decoder.Decode(&doc)
		return doc, err
	}
	for _, fault := range []string{"valid", "wrong-subject", "wrong-builder", "missing-tool", "missing-checkpoint"} {
		t.Run(fault, func(t *testing.T) {
			// Independently specified SLSA v1 materials of the reviewed publication.
			materials := []any{
				map[string]any{"uri": "https://github.com/stanimirivanov/perfeng-deploy.git", "digest": map[string]any{"gitCommit": revision}},
				map[string]any{"uri": "https://dl.k8s.io/release/v1.35.0/bin/linux/amd64/kubectl", "digest": map[string]any{"sha256": "a2e984a18a0c063279d692533031c1eff93a262afcc0afdc517375432d060989"}},
				map[string]any{"uri": "https://get.helm.sh/helm-v4.1.4-linux-amd64.tar.gz", "digest": map[string]any{"sha256": "70b2c30a19da4db264dfd68c8a3664e05093a361cefd89572ffb36f8abfa3d09"}},
			}
			if fault == "missing-tool" {
				materials = materials[:2]
			}
			builder := signer
			if fault == "wrong-builder" {
				builder = "unexpected"
			}
			subject := digest
			if fault == "wrong-subject" {
				subject = strings.Repeat("c", 64)
			}
			predicate := map[string]any{"buildDefinition": map[string]any{"buildType": "https://github.com/stanimirivanov/perfeng-deploy/release/v2", "externalParameters": map[string]any{"target": index["target"]}, "internalParameters": map[string]any{}, "resolvedDependencies": materials}, "runDetails": map[string]any{"builder": map[string]any{"id": builder}}}
			statement := map[string]any{"_type": "https://in-toto.io/Statement/v1", "predicateType": "https://slsa.dev/provenance/v1", "subject": []any{map[string]any{"name": "ghcr.io/stanimirivanov/perfeng-deploy/releases", "digest": map[string]any{"sha256": subject}}}, "predicate": predicate}
			raw, err := json.Marshal(statement)
			if err != nil {
				t.Fatal(err)
			}
			inclusion := map[string]any{"checkpoint": map[string]any{"envelope": "independent-checkpoint-canary"}}
			if fault == "missing-checkpoint" {
				delete(inclusion, "checkpoint")
			}
			bundle := map[string]any{"verificationMaterial": map[string]any{"tlogEntries": []any{map[string]any{"inclusionProof": inclusion}}}, "dsseEnvelope": map[string]any{"payloadType": "application/vnd.in-toto+json", "payload": base64.StdEncoding.EncodeToString(raw)}}
			if fault == "valid" {
				if provenance.CheckClaims(bundle, nil, approval.Selection{Descriptor: ref, Signer: signer}, decode) == nil {
					t.Fatal("missing build inputs")
				}
			}
			err = provenance.CheckClaims(bundle, index, approval.Selection{Descriptor: ref, Signer: signer}, decode)
			if (err == nil) != (fault == "valid") {
				t.Fatalf("unexpected proof claims decision: %v", err)
			}
		})
	}
}

func TestMalformedProof(t *testing.T) {
	type doc = map[string]any
	raw, err := os.ReadFile("../../tests/fixtures/installer-provenance/provenance.json")
	if err != nil {
		t.Fatal(err)
	}
	decode := func(data []byte) (doc, error) { var obj doc; err := json.Unmarshal(data, &obj); return obj, err }
	data, err := decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	var selected approval.Selection
	if provenance.CheckClaims(data, nil, selected, nil) == nil || provenance.CheckClaims(nil, nil, selected, decode) == nil {
		t.Fatal("missing proof or decoder")
	}
	env := data["dsseEnvelope"].(doc)
	if err := provenance.CheckClaims(data, nil, selected, decode); err == nil || !strings.Contains(err.Error(), "invalid selected provenance subject") {
		t.Fatal(err)
	}
	selected.Descriptor = "example@sha256:" + strings.Repeat("a", 64)
	for _, bad := range []string{"", "!", "AA==", "e30="} {
		env["payload"] = bad
		if provenance.CheckClaims(data, nil, selected, decode) == nil {
			t.Fatal("bad payload")
		}
	}
	delete(env, "payloadType")
	if provenance.CheckClaims(data, nil, selected, decode) == nil {
		t.Fatal("no payload type")
	}
}
