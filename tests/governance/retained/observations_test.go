package retained

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"regexp"
	"testing"
	"time"

	"github.com/stanimirivanov/perfeng-deploy/internal/approval"
	records "github.com/stanimirivanov/perfeng-deploy/internal/retained"
	"github.com/stanimirivanov/perfeng-deploy/tests/witness"
)

var traceHash = regexp.MustCompile("^sha256:[a-f0-9]{64}$")
var challenge = regexp.MustCompile("^[a-f0-9]{32}$")

// These are the expected calls in execution order, independent of the recorder.
// Negative controls never count as successful stages.
func checkCalls(calls []witness.Call, seen map[string]bool) bool {
	proposals := []string{"preview-migration", "migration", "observe-migration", "migration", "policy-publication", "policy-publication", "run-status", "verify-original", "deliver-seaweedfs", "workload-access", "sync-postgres", "sync-seaweedfs"}
	if len(calls) != 37 {
		return false
	}
	for i, c := range calls {
		op, proof, code, host := "preflight", "none", 1, false
		switch n := i + 1; n {
		case 1, 7, 22, 24, 26, 28, 37:
			proof, code, host = "verified", 0, true
		case 2, 3:
			proof = "verified"
		case 8:
			op = "vacancy"
		case 25:
			op, proof = "host-missing", "verified"
		case 33:
			proof = "setup"
		case 34:
			proof = "launch"
		case 35:
			proof = "interrupted"
		case 36:
			proof, op = "rejected", "proof-failure"
		default:
			if n >= 9 && n <= 20 {
				op = proposals[n-9]
			}
		}
		if c.Operation != op || c.Proof != proof || c.Host != host || c.Exit != code || !traceHash.MatchString(c.Trace) || seen[c.Trace] {
			return false
		}
		seen[c.Trace] = true
	}
	return true
}

func validRuns(data []byte, report, run, root string, now time.Time) bool {
	var pair []witness.Signed
	if len(data) > 256<<10 || json.Unmarshal(data, &pair) != nil || len(pair) != 2 || !challenge.MatchString(run) {
		return false
	}
	canonical, err := json.Marshal(pair)
	if err != nil || !bytes.Equal(canonical, data) {
		return false
	}
	seen := map[string]bool{}
	for i, r := range pair {
		if r.Run != run || r.Slot != i+1 || r.Report != report || !r.Start.Before(r.End) || now.Before(r.End) || now.Sub(r.Start) > time.Hour || i == 1 && !pair[0].End.Before(r.Start) ||
			r.Before == "" || r.Before != r.After || seen[r.Before] || !checkCalls(r.Calls, seen) || len(r.Inputs) != 5 {
			return false
		}
		seen[r.Before] = true
		input := approval.RetainedRecords{Enrollment: r.Inputs["enrollment/enrollment.json"], Policy: r.Inputs["enrollment/policy.dsse.json"], Approval: r.Inputs["anonymous/approval.dsse.json"], Membership: r.Inputs["anonymous/approval-membership.json"], Receipt: r.Inputs["anonymous/receipt.json"]}
		var enrollment struct{ OperationsKey []byte }
		if json.Unmarshal(input.Enrollment, &enrollment) != nil || len(enrollment.OperationsKey) != ed25519.PublicKeySize || seen[string(enrollment.OperationsKey)] {
			return false
		}
		seen[string(enrollment.OperationsKey)] = true
		payload, err := json.Marshal(r.Observation)
		if err != nil || !ed25519.Verify(enrollment.OperationsKey, payload, r.Signature) {
			return false
		}
		selection, err := approval.ResolveRetained(r.End, input, records.Decode)
		if err != nil || selection.Bundle != "ghcr.io/stanimirivanov/perfeng-deploy/releases@sha256:b6789ab3b9ccc07b25e9bfd9c324db8a73ad15cf856e3af124af9a9bc14fb395" || selection.Project != "perfeng" || selection.TrustedRootDigest != root || selection.PolicyVersion != 1 || selection.Signer != "builder@perfeng.invalid" || selection.Issuer != "https://issuer.example" || selection.Descriptor != "ghcr.io/stanimirivanov/perfeng-deploy/releases@sha256:8ff58be08a8630b4b597cda91ff03727f0817ad143f1204d7681a9c632cad46c" {
			return false
		}
		if _, err := approval.ResolveRetained(now, input, records.Decode); err != nil {
			return false
		}
	}
	return true
}

func verifyRuns(t *testing.T, file string, report []byte) {
	t.Helper()
	data := load(t, file+".runs")
	run := os.Getenv("PERFENG_CHALLENGE")
	root := digest(load(t, "../../fixtures/installer-provenance/trusted-root.json"))
	now := time.Now().UTC()
	valid := func(data []byte) bool { return validRuns(data, digest(report), run, root, now) }
	if digest(data) != "sha256:"+os.Getenv("PERFENG_SEAL") || !valid(data) {
		t.Fatal("missing or inconsistent session observations")
	}
	if validRuns(data, digest(report), run, root, now.Add(24*time.Hour)) || validRuns(data, digest(report), "", root, now) {
		t.Fatal("stale observation accepted")
	}
	for name, change := range map[string]func([]witness.Signed){
		"duplicate":   func(p []witness.Signed) { p[1] = p[0] },
		"order":       func(p []witness.Signed) { p[0], p[1] = p[1], p[0] },
		"stale":       func(p []witness.Signed) { p[1].Start = p[0].End },
		"missing":     func(p []witness.Signed) { p[1].Calls = p[1].Calls[:36] },
		"interrupted": func(p []witness.Signed) { p[0].Calls[35].Proof = "interrupted" },
		"host":        func(p []witness.Signed) { p[1].Calls[20].Host = true },
		"substituted": func(p []witness.Signed) { p[0].Inputs = p[1].Inputs },
	} {
		var p []witness.Signed
		if json.Unmarshal(data, &p) != nil {
			t.Fatal(name)
		}
		change(p)
		raw, err := json.Marshal(p)
		if err != nil || valid(raw) {
			t.Fatal("false observation accepted", name)
		}
	}
}
