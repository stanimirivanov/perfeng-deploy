package approval_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/stanimirivanov/perfeng-deploy/internal/approval"
)

// Only used for well-formed synthetic JSON in these approval-domain tests.
// D2 owns ambiguous, invalid, duplicate and bounded decoding cases.
func fixtureDecode(raw []byte) (map[string]any, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var object map[string]any
	err := decoder.Decode(&object)
	return object, err
}

func encoded(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func signed(t *testing.T, key ed25519.PrivateKey, kind string, value any) []byte {
	t.Helper()
	payload := encoded(t, value)
	message := fmt.Appendf(nil, "DSSEv1 %d %s %d ", len(kind), kind, len(payload))
	return encoded(t, map[string]any{
		"payloadType": kind, "payload": base64.StdEncoding.EncodeToString(payload),
		"signatures": []map[string]string{{"sig": base64.StdEncoding.EncodeToString(ed25519.Sign(key, append(message, payload...)))}},
	})
}

func TestResolveRetainedSelection(t *testing.T) {
	const project = "perfeng-checkout-439"
	const pkg = "ghcr.io/stanimirivanov/perfeng-deploy/releases"
	const policyKind = "application/vnd.perfeng.policy.v1+json"
	const approvalKind = "application/vnd.perfeng.approval.v1+json"
	digest := "sha256:" + strings.Repeat("a", 64)
	bundle := "sha256:" + strings.Repeat("b", 64)
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	enrollment := map[string]any{"project": project, "package": pkg, "minimumVersion": 2, "operationsKey": base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	decision := map[string]any{"project": project, "descriptor": pkg + "@" + digest, "bundle": pkg + "@" + bundle, "approvedAt": "2026-12-27T09:00:00Z"}
	for _, fault := range []string{"valid", "stale", "rollback", "denied", "bad-signature", "swapped-receipt", "missing-proof", "postdated", "wrong-package", "bad-issued", "bad-expires", "bad-deny", "invalid-member", "invalid-encoding", "bad-record", "numeric-floor", "fractional-floor", "bad-receipt"} {
		t.Run(fault, func(t *testing.T) {
			selection := map[string]any{}
			for k, v := range decision {
				selection[k] = v
			}
			if fault == "postdated" {
				selection["approvedAt"] = "2026-12-27T11:30:00Z"
			}
			if fault == "wrong-package" {
				selection["bundle"] = "ghcr.io/other/releases@" + bundle
			}
			rawApproval := signed(t, key, approvalKind, selection)
			commit, objects := proof(t, project, digest, rawApproval)
			policy := map[string]any{
				"project": project, "version": 2, "issuedAt": "2026-12-27T10:00:00Z", "expiresAt": "2026-12-27T13:00:00Z",
				"approvalCommit": commit, "issuer": "https://token.actions.githubusercontent.com", "signer": "reviewed builder",
				"trustedRootDigest": "sha256:" + strings.Repeat("c", 64), "deniedReleases": []string{}, "deniedSigners": []string{},
			}
			if fault == "stale" {
				policy["expiresAt"] = "2026-12-27T11:00:00Z"
			}
			if fault == "rollback" {
				policy["version"] = 1
			}
			if fault == "denied" {
				policy["deniedReleases"] = []string{digest}
			}
			switch fault {
			case "bad-issued":
				policy["issuedAt"] = "yesterday"
			case "bad-expires":
				policy["expiresAt"] = "2026-12-27"
			case "bad-deny":
				policy["deniedSigners"] = false
			}
			signingKey := key
			if fault == "bad-signature" {
				signingKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, ed25519.SeedSize))
			}
			receipt := []byte(fmt.Sprintf("{\n  \"bundle\": \"%s@%s\",\n  \"descriptor\": \"%s@%s\"\n}\n", pkg, bundle, pkg, digest))
			if fault == "swapped-receipt" {
				receipt = bytes.Replace(receipt, []byte(bundle), []byte(digest), 1)
			}
			if fault == "missing-proof" {
				objects = objects[:5]
			}
			input := approval.RetainedRecords{Enrollment: encoded(t, enrollment), Policy: signed(t, signingKey, policyKind, policy), Approval: rawApproval, Membership: encoded(t, map[string]any{"objects": objects}), Receipt: receipt}
			switch fault {
			case "bad-receipt":
				input.Receipt = []byte("{}")
			case "numeric-floor", "fractional-floor":
				e := maps.Clone(enrollment)
				e["minimumVersion"] = "1"
				if fault == "fractional-floor" {
					e["minimumVersion"] = 1.5
				}
				input.Enrollment = encoded(t, e)
			case "bad-record":
				input.Membership = nil
			case "invalid-member", "invalid-encoding":
				var x any = 1
				if fault == "invalid-encoding" {
					x = "%%%"
				}
				input.Membership = encoded(t, map[string]any{"objects": []any{x, "", "", "", "", ""}})
			}
			if fault == "valid" {
				bad := []approval.RetainedRecords{}
				for _, s := range []string{"", "{}", `{"payloadType":"application/vnd.perfeng.policy.v1+json","signatures":[0],"payload":"AA=="}`, `{"payloadType":"application/vnd.perfeng.policy.v1+json","signatures":[{}],"payload":"AA=="}`, `{"payloadType":"application/vnd.perfeng.policy.v1+json","signatures":[{"sig":"AA=="}],"payload":"!"}`} {
					in := input
					in.Policy = []byte(s)
					bad = append(bad, in)
				}
				in := input
				in.Approval = append(bytes.Clone(input.Approval), ' ')
				bad = append(bad, in)
				in = input
				in.Receipt = nil
				bad = append(bad, in)
				in = input
				in.Enrollment = nil
				bad = append(bad, in)
				for i, in := range bad {
					if _, err := approval.ResolveRetained(now, in, fixtureDecode); err == nil {
						t.Fatalf("invalid record %d", i)
					}
				}
				if _, err := approval.ResolveRetained(now, input, nil); err == nil {
					t.Fatal("missing decoder")
				}
			}
			selected, err := approval.ResolveRetained(now, input, fixtureDecode)
			if fault != "bad-receipt" && fault != "swapped-receipt" {
				input.Receipt = nil
				got, e := approval.ResolveRequested(now, digest, input, fixtureDecode)
				if (e == nil) != (fault == "valid") || got != selected {
					t.Fatalf("acquisition %+v (%v), retained %+v (%v)", got, e, selected, err)
				}
				if fault == "valid" {
					if !bytes.Equal(got.ReceiptBytes(), receipt) {
						t.Fatal("receipt encoding changed")
					}
					for _, wrong := range []string{"", bundle, pkg + "@" + digest} {
						if _, e := approval.ResolveRequested(now, wrong, input, fixtureDecode); e == nil {
							t.Fatal("accepted substituted request")
						}
					}
				}
			}
			if fault == "valid" {
				if err != nil || selected.Descriptor != pkg+"@"+digest || selected.Bundle != pkg+"@"+bundle || selected.PolicyVersion != 2 {
					t.Fatalf("got %+v (%v)", selected, err)
				}
			} else if err == nil || selected != (approval.Selection{}) {
				t.Fatalf("fault admitted: %+v (%v)", selected, err)
			}
		})
	}
}
