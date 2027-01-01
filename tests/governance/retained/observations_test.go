package retained

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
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
	if len(calls) != 43 {
		return false
	}
	for i, c := range calls {
		op, proof, code, host := "preflight", "none", 1, false
		switch n := i + 1; n {
		case 1, 7, 22, 24, 26, 28, 37, 39, 41, 43:
			proof, code, host = "verified", 0, true
		case 40:
			op, proof, host = "full-device", "verified", true
		case 42:
			op, proof, host = "closed-pipe", "verified", true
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
		delivery, diagnostic := "", ""
		if code == 0 {
			delivery = "complete"
		} else if host {
			delivery = map[string]string{"full-device": "ENOSPC", "closed-pipe": "EPIPE"}[op]
			diagnostic = "perfeng-install retained-release refused [input-output]: discard incomplete output, restore writable stdout and repeat preflight.\n"
		}
		if c.Delivery != delivery || c.Diagnostic != diagnostic {
			return false
		}
		if (i >= 1 && i <= 5) != (len(c.Policy) > 0) || c.Operation != op || c.Proof != proof || c.Host != host || c.Exit != code || !traceHash.MatchString(c.Trace) || seen[c.Trace] {
			return false
		}
		seen[c.Trace] = true
	}
	return true
}

var installed = replay{"Installed offline preflight", "retained-release", "vacancy", []checkpoint{
	{"retained-release", []string{"preflight"}},
}}

// Only use markers from the independently checked canonical report.
// The external seal binds both observations. Once it matches, a failed
// session cannot supply credit to its peer or erase the peer's own proof.
func observedProgress(data, report []byte, run, root string, now time.Time) [2][]string {
	var result [2][]string
	var markers struct{ Sessions []struct{ Last string } }
	if json.Unmarshal(report, &markers) != nil || len(markers.Sessions) != 2 {
		return result
	}
	var pair []witness.Signed
	if len(data) > 256<<10 || json.Unmarshal(data, &pair) != nil || len(pair) != 2 || !challenge.MatchString(run) {
		return result
	}
	canonical, err := json.Marshal(pair)
	if err != nil || !bytes.Equal(canonical, data) {
		return result
	}
	if !pair[0].End.Before(pair[1].Start) {
		return result
	}
	seen := map[string]bool{}
	for i, r := range pair {
		local := map[string]bool{}
		if !validSession(r, i+1, digest(report), run, root, now, local) {
			continue
		}
		for id := range local {
			if seen[id] {
				return [2][]string{}
			}
			seen[id] = true
		}
		result[i] = []string{r.Calls[0].Operation, markers.Sessions[i].Last}
	}
	return result
}

func validSession(r witness.Signed, slot int, report, run, root string, now time.Time, seen map[string]bool) bool {
	if r.Cosign != cosignHash || r.Kubectl != kubectlHash || r.Run != run || r.Slot != slot || r.Report != report || !r.Start.Before(r.End) || now.Before(r.End) || now.Sub(r.Start) > time.Hour ||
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
	if !policyControls(input, r.Calls, r.End) {
		return false
	}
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
	return true
}

func verifyRuns(t *testing.T, file string, report []byte) [2][]string {
	t.Helper()
	kubectl, err := exec.LookPath("kubectl")
	if err != nil || !pinned(kubectl, kubectlHash) || !pinned(os.Getenv("PERFENG_TEST_COSIGN"), cosignHash) {
		t.Fatal("missing or changed staged tool")
	}
	data := load(t, file+".runs")
	run := os.Getenv("PERFENG_CHALLENGE")
	root := digest(load(t, "../../fixtures/installer-provenance/trusted-root.json"))
	now := time.Now().UTC()
	valid := func(data []byte, run string, at time.Time) bool {
		observed := observedProgress(data, report, run, root, at)
		return observed[0] != nil && observed[1] != nil
	}
	var observed [2][]string
	if digest(data) == "sha256:"+os.Getenv("PERFENG_SEAL") {
		observed = observedProgress(data, report, run, root, now)
	}
	if observed[0] == nil || observed[1] == nil {
		return observed
	}
	if valid(data, run, now.Add(24*time.Hour)) || valid(data, "", now) {
		t.Fatal("stale observation accepted")
	}
	var original []witness.Signed
	if json.Unmarshal(data, &original) != nil {
		t.Fatal("invalid observations")
	}
	for i := range original {
		calls := original[i].Calls
		// Challenge the comparison itself, independently of signature failure.
		if checkCalls(calls[:39], map[string]bool{}) {
			t.Fatal("omitted output probes accepted")
		}
		for n := 38; n < len(calls); n++ {
			for _, change := range []func(*witness.Call){
				func(c *witness.Call) { c.Delivery = "" },
				func(c *witness.Call) { c.Diagnostic = "unexpected" },
				func(c *witness.Call) { c.Exit = 1 - c.Exit },
				func(c *witness.Call) { c.Trace = calls[0].Trace },
				func(c *witness.Call) { c.Proof = "none" },
				func(c *witness.Call) { c.Host = false },
			} {
				altered := append([]witness.Call(nil), calls...)
				change(&altered[n])
				if checkCalls(altered, map[string]bool{}) {
					t.Fatal("contradictory output probe accepted", n+1)
				}
			}
		}
		original[i].Calls = calls[1:]
		changed, err := json.Marshal(original)
		original[i].Calls = calls
		damaged := observedProgress(changed, report, run, root, now)
		if err != nil || damaged[i] != nil || damaged[1-i] == nil {
			t.Fatal("missing initial execution misattributed", i+1)
		}
	}
	for _, r := range original {
		input := approval.RetainedRecords{Enrollment: r.Inputs["enrollment/enrollment.json"], Policy: r.Inputs["enrollment/policy.dsse.json"], Approval: r.Inputs["anonymous/approval.dsse.json"], Membership: r.Inputs["anonymous/approval-membership.json"], Receipt: r.Inputs["anonymous/receipt.json"]}
		for _, n := range []int{1, 2, 3, 4, 5} {
			calls := append([]witness.Call{}, r.Calls...)
			calls[n].Policy = r.Calls[n%5+1].Policy
			if policyControls(input, calls, r.End) {
				t.Fatal("substituted policy admitted", n)
			}
		}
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
		if err != nil || valid(raw, run, now) {
			t.Fatal("false observation accepted", name)
		}
	}
	return observed
}

const cosignHash = "sha256:46dbdcb5467a3dfec2526923d0b3365e40c8d9dc00ec23d5aca3437449e8cbfd"
const kubectlHash = "sha256:a2e984a18a0c063279d692533031c1eff93a262afcc0afdc517375432d060989"

func pinned(path, want string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode()&0111 == 0 || info.Size() > 200<<20 {
		return false
	}
	h := sha256.New()
	_, err = io.Copy(h, f)
	return err == nil && fmt.Sprintf("sha256:%x", h.Sum(nil)) == want
}

// Replay each captured signed control. Failure due solely to age must
// have future expiry. Failure due to expiry must still be younger than 24h.
func policyControls(input approval.RetainedRecords, calls []witness.Call, now time.Time) bool {
	var base struct{ Payload []byte }
	var policy map[string]any
	if len(calls) < 6 || json.Unmarshal(input.Policy, &base) != nil || json.Unmarshal(base.Payload, &policy) != nil || policy == nil {
		return false
	}
	issued, err := time.Parse(time.RFC3339, fmt.Sprint(policy["issuedAt"]))
	if err != nil {
		return false
	}
	for i := 1; i <= 5; i++ {
		input.Policy = calls[i].Policy
		var envelope struct{ Payload []byte }
		var p struct {
			IssuedAt, ExpiresAt           time.Time
			DeniedReleases, DeniedSigners []string
		}
		if json.Unmarshal(input.Policy, &envelope) != nil || json.Unmarshal(envelope.Payload, &p) != nil {
			return false
		}
		if !matchesPolicy(policy, issued, i, envelope.Payload) {
			return false
		}
		selected, err := approval.ResolveRetained(now, input, records.Decode)
		switch i {
		case 1, 5:
			if err == nil || err.Error() != "policy denies release or signer or has an invalid revocation list" || (i == 1) != (len(p.DeniedReleases) == 1) || (i == 5) != (len(p.DeniedSigners) == 1) {
				return false
			}
		case 2:
			if err != nil || selected.PolicyVersion != 2 {
				return false
			}
		case 3, 4:
			if !errors.Is(err, approval.ErrPolicyFreshness) || p.IssuedAt.After(now) || !p.IssuedAt.Before(p.ExpiresAt) || (i == 4) != now.Before(p.ExpiresAt) || (i == 4) != (now.Sub(p.IssuedAt) >= 24*time.Hour) {
				return false
			}
		}
	}
	return true
}

func TestToolBinding(t *testing.T) {
	file := t.TempDir() + "/tool"
	good := []byte("expected bytes")
	for _, data := range [][]byte{nil, good, []byte("other"), good} {
		if data != nil {
			if err := os.WriteFile(file, data, 0700); err != nil {
				t.Fatal(err)
			}
		}
		if pinned(file, digest(good)) != bytes.Equal(good, data) {
			t.Fatal("staged tool check")
		}
	}
}

func matchesPolicy(policy map[string]any, issued time.Time, i int, payload []byte) bool {
	expected := maps.Clone(policy)
	expected["version"] = 2
	expected["deniedReleases"] = []string{}
	expected["deniedSigners"] = []string{}
	switch i {
	case 1:
		expected["deniedReleases"] = []string{"sha256:8ff58be08a8630b4b597cda91ff03727f0817ad143f1204d7681a9c632cad46c"}
	case 5:
		expected["deniedSigners"] = []string{"builder@perfeng.invalid"}
	case 3:
		expected["issuedAt"] = issued.Add(-time.Hour).Format(time.RFC3339)
		expected["expiresAt"] = issued.Format(time.RFC3339)
	case 4:
		expected["issuedAt"] = issued.Add(-24 * time.Hour).Format(time.RFC3339)
	}
	// Bad revocation lists and real denials share one operator error.
	// Match the exact single change before accepting a refusal.
	want, err := json.Marshal(expected)
	return err == nil && bytes.Equal(payload, want)
}

func TestDenialTargets(t *testing.T) {
	for _, tc := range []struct {
		slot                   int
		key, target, malformed string
	}{
		{1, "deniedReleases", "sha256:8ff58be08a8630b4b597cda91ff03727f0817ad143f1204d7681a9c632cad46c", "invalid"},
		{5, "deniedSigners", "builder@perfeng.invalid", ""},
	} {
		candidate := map[string]any{"version": 2, "deniedReleases": []string{}, "deniedSigners": []string{}}
		for _, value := range []string{tc.target, tc.malformed, tc.target} {
			candidate[tc.key] = []string{value}
			raw, err := json.Marshal(candidate)
			if err != nil || matchesPolicy(map[string]any{}, time.Time{}, tc.slot, raw) != (value == tc.target) {
				t.Fatal(tc.key)
			}
		}
	}
}
