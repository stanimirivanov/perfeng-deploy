package approval

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

const policyKind = "application/vnd.perfeng.policy.v1+json"
const approvalKind = "application/vnd.perfeng.approval.v1+json"
const proofLimit = 3 << 20
const utcFormat = "2006-01-02T15:04:05Z"

var packagePattern = regexp.MustCompile(`^ghcr\.io/(?:[a-z0-9]+(?:[._-][a-z0-9]+)*/)+[a-z0-9]+(?:[._-][a-z0-9]+)*$`)

// ErrPolicyFreshness identifies the existing policy-freshness refusal.
var ErrPolicyFreshness = errors.New("policy outside freshness window")

var ErrReceipt = errors.New("installer receipt mismatch")

// RetainedRecords contains bounded bytes from an independently checked session.
type RetainedRecords struct {
	Enrollment, Policy, Approval, Membership, Receipt []byte
}

// Selection identifies the Operations decision only. Layout and independent
// attestation checks are required before the installer can report preflight passed.
type Selection struct {
	Project, Descriptor, Bundle, Signer, Issuer, TrustedRootDigest, ApprovalCommit string
	PolicyVersion                                                                  int64
}

// DecodeObject is the strict external-record boundary. The caller must enforce
// UTF-8, nested duplicate names, recursion bounds and exact JSON number types.
// This seam allows integration with D2 without defining another JSON codec.
type DecodeObject func([]byte) (map[string]any, error)

// ResolveRetained verifies the signed policy and leaf under the independent
// enrollment, replaying membership and comparing the exact retained receipt.
func ResolveRetained(now time.Time, input RetainedRecords, decode DecodeObject) (Selection, error) {
	return resolve(now, "", input, decode)
}

// ResolveRequested checks a digest against the same signed records before
// acquisition. A retained receipt cannot supply or override the request.
func ResolveRequested(now time.Time, digest string, input RetainedRecords, decode DecodeObject) (Selection, error) {
	if !digestPattern.MatchString(digest) || input.Receipt != nil {
		return Selection{}, ErrReceipt
	}
	return resolve(now, digest, input, decode)
}

// ReceiptBytes preserves the exact v1 encoding of verified ASCII references.
func (s Selection) ReceiptBytes() []byte {
	return fmt.Appendf(nil, "{\n  \"bundle\": \"%s\",\n  \"descriptor\": \"%s\"\n}\n", s.Bundle, s.Descriptor)
}

func resolve(now time.Time, requested string, input RetainedRecords, decode DecodeObject) (Selection, error) {
	if decode == nil || len(input.Enrollment) > recordLimit || len(input.Policy) > recordLimit || len(input.Approval) > recordLimit || len(input.Receipt) > recordLimit || len(input.Membership) > proofLimit {
		return Selection{}, errors.New("trust record exceeds size limit or decoder unavailable")
	}
	enrollment, err := decode(input.Enrollment)
	if err != nil {
		return Selection{}, err
	}
	project, pkg := text(enrollment, "project"), text(enrollment, "package")
	floor := version(enrollment, "minimumVersion")
	key, err := base64Bytes(text(enrollment, "operationsKey"))
	if err != nil || len(key) != ed25519.PublicKeySize || !fields(enrollment, "project", "package", "minimumVersion", "operationsKey") || !projectPattern.MatchString(project) || !packagePattern.MatchString(pkg) || floor < 1 {
		return Selection{}, errors.New("invalid Operations enrollment")
	}
	digest := requested
	if requested == "" {
		receipt, err := decode(input.Receipt)
		if err != nil {
			return Selection{}, err
		}
		var ok bool
		digest, ok = strings.CutPrefix(text(receipt, "descriptor"), pkg+"@")
		if !ok || !digestPattern.MatchString(digest) || !fields(receipt, "descriptor", "bundle") {
			return Selection{}, errors.New("select one approved SHA-256 descriptor digest")
		}
	}
	ref := pkg + "@" + digest
	policy, err := signedRecord(input.Policy, policyKind, key, decode)
	if err != nil {
		return Selection{}, err
	}
	selected, issued, err := currentPolicy(now, project, digest, floor, policy)
	if err != nil {
		return Selection{}, err
	}
	proof, err := decode(input.Membership)
	if err != nil {
		return Selection{}, err
	}
	entries, ok := proof["objects"].([]any)
	if !ok || len(entries) != 6 || !fields(proof, "objects") {
		return Selection{}, invalidMembership
	}
	objects := make([][]byte, len(entries))
	for i, entry := range entries {
		encoded, ok := entry.(string)
		if !ok {
			return Selection{}, invalidMembership
		}
		objects[i], err = base64Bytes(encoded)
		if err != nil {
			return Selection{}, invalidMembership
		}
	}
	if err := ReplayMembership(selected.ApprovalCommit, project, digest, objects, input.Approval); err != nil {
		return Selection{}, err
	}
	decision, err := signedRecord(input.Approval, approvalKind, key, decode)
	if err != nil {
		return Selection{}, err
	}
	bundle := text(decision, "bundle")
	bundleDigest, ok := strings.CutPrefix(bundle, pkg+"@")
	approved, err := utc(decision, "approvedAt")
	if err != nil || !fields(decision, "project", "descriptor", "bundle", "approvedAt") || text(decision, "project") != project || text(decision, "descriptor") != ref || !ok || !digestPattern.MatchString(bundleDigest) || approved.After(issued) {
		return Selection{}, errors.New("approval differs from selected policy and release")
	}
	selected.Descriptor, selected.Bundle = ref, bundle
	if requested == "" && !bytes.Equal(input.Receipt, selected.ReceiptBytes()) {
		return Selection{}, ErrReceipt
	}
	return selected, nil
}

func currentPolicy(now time.Time, project, digest string, floor int64, obj map[string]any) (Selection, time.Time, error) {
	selected := Selection{Project: project, PolicyVersion: version(obj, "version"), Signer: text(obj, "signer"), Issuer: text(obj, "issuer"), TrustedRootDigest: text(obj, "trustedRootDigest"), ApprovalCommit: text(obj, "approvalCommit")}
	if !fields(obj, "project", "version", "issuedAt", "expiresAt", "approvalCommit", "issuer", "signer", "trustedRootDigest", "deniedReleases", "deniedSigners") || text(obj, "project") != project || selected.PolicyVersion < floor || selected.Signer == "" || selected.Issuer == "" || !commitPattern.MatchString(selected.ApprovalCommit) || !digestPattern.MatchString(selected.TrustedRootDigest) {
		return Selection{}, time.Time{}, errors.New("invalid selected policy")
	}
	issued, err := utc(obj, "issuedAt")
	if err != nil {
		return Selection{}, time.Time{}, err
	}
	expires, err := utc(obj, "expiresAt")
	if err != nil {
		return Selection{}, time.Time{}, err
	}
	if now.Before(issued) || !now.Before(expires) || now.Sub(issued) >= 24*time.Hour {
		return Selection{}, time.Time{}, ErrPolicyFreshness
	}
	if !allowed(obj["deniedReleases"], digest, true) || !allowed(obj["deniedSigners"], selected.Signer, false) {
		return Selection{}, time.Time{}, errors.New("policy denies release or signer or has an invalid revocation list")
	}
	return selected, issued, nil
}

func signedRecord(raw []byte, kind string, key ed25519.PublicKey, decode DecodeObject) (map[string]any, error) {
	envelope, err := decode(raw)
	if err != nil {
		return nil, err
	}
	signatures, ok := envelope["signatures"].([]any)
	if !ok || len(signatures) != 1 || !fields(envelope, "payloadType", "payload", "signatures") || text(envelope, "payloadType") != kind {
		return nil, errors.New("unexpected DSSE envelope")
	}
	signature, ok := signatures[0].(map[string]any)
	if !ok {
		return nil, errors.New("one Operations signature required")
	}
	sig, err := base64Bytes(text(signature, "sig"))
	if err != nil {
		return nil, err
	}
	payload, err := base64Bytes(text(envelope, "payload"))
	if err != nil {
		return nil, err
	}
	message := fmt.Appendf(nil, "DSSEv1 %d %s %d ", len(kind), kind, len(payload))
	if !ed25519.Verify(key, append(message, payload...), sig) {
		return nil, errors.New("invalid Operations signature")
	}
	return decode(payload)
}

func fields(obj map[string]any, keys ...string) bool {
	if len(obj) != len(keys) {
		return false
	}
	for _, key := range keys {
		if _, ok := obj[key]; !ok {
			return false
		}
	}
	return true
}

func text(obj map[string]any, key string) string {
	value, _ := obj[key].(string)
	return value
}

func version(obj map[string]any, key string) int64 {
	number, ok := obj[key].(json.Number)
	if !ok {
		return 0
	}
	value, err := number.Int64()
	if err != nil {
		return 0
	}
	return value
}

func utc(obj map[string]any, key string) (time.Time, error) {
	value := text(obj, key)
	parsed, err := time.Parse(utcFormat, value)
	if err != nil || parsed.Format(utcFormat) != value || parsed.Year() < 1 {
		return time.Time{}, errors.New("invalid UTC timestamp")
	}
	return parsed, nil
}

func base64Bytes(value string) ([]byte, error) {
	if value == "" || strings.ContainsAny(value, "\r\n") {
		return nil, errors.New("invalid trust record encoding")
	}
	raw, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return nil, errors.New("invalid trust record encoding")
	}
	return raw, nil
}

func allowed(value any, identity string, digest bool) bool {
	items, ok := value.([]any)
	if !ok {
		return false
	}
	for _, item := range items {
		name, ok := item.(string)
		if !ok || name == "" || (digest && !digestPattern.MatchString(name)) || name == identity {
			return false
		}
	}
	return true
}
