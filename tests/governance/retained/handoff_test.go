package retained

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const boundary = `The last successful Go check in both isolated sessions is retained preflight.
The descriptor in its output identifies the signed fixture. Infrastructure
owns the next check, host vacancy, which the candidate refuses. Stop there.
Without the original receipt, no preflight result or host check is credited.
Operations must restore the original receipt before retrying preflight.
Migration and policy publication remain unavailable, including recovery.`

func load(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestCandidateBook(t *testing.T) { checkBook(t) }

func checkBook(t *testing.T) {
	book := string(load(t, "../../../docs/installer-runbook.md"))
	const freshness = `After proof verification it rechecks the signed policy and all five retained
records. A changed record or withdrawn approval stops the check before kubectl.
Ask Operations to confirm the current selection. Never reinstate a withdrawn
approval from a local copy.`
	if strings.Count(book, freshness) != 1 {
		t.Fatal("missing policy recheck and safe withdrawal response")
	}
	if strings.Count(book, boundary) != 1 || !strings.Contains(book, "Keep the approved distribution in use.\n\n"+boundary+"\n\nOperations and Infrastructure supply") {
		t.Fatal("missing or inconsistent Go stop and recovery in approved inputs")
	}
}

// Independently reproduce the exact installed bytes with only reviewed Go
// sources. This also excludes embedded lab assets and contributor packages.
func rebuild(t *testing.T, rows inventory) []byte {
	dir := t.TempDir()
	const sources = `go.mod go.sum
cmd/perfeng-install/main.go
internal/approval/membership.go internal/approval/retained.go internal/cli/route.go
internal/layout/graph.go internal/layout/manifests.go internal/layout/members.go
internal/preflight/host_linux.go internal/preflight/records.go internal/preflight/session_linux.go internal/preflight/verify.go
internal/provenance/claims.go internal/provenance/verify_linux.go
internal/release/archive.go internal/release/content.go internal/release/inventory.go internal/release/literals.go
internal/release/materials.go internal/release/references.go internal/retained/json.go internal/retained/read.go`
	for _, name := range strings.Fields(sources) {
		for id, r := range rows {
			if r[2] != "proposal-only" {
				continue
			}
			for _, location := range strings.Split(r[3], " | ") {
				path := filepath.Clean(location)
				if name == path || strings.HasPrefix(name, path+"/") {
					t.Fatalf("proposal %s included at %s", id, name)
				}
			}
		}
		dest := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dest, load(t, "../../../"+name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.CommandContext(t.Context(), "go", "build", "-trimpath", "-buildvcs=false", "-o", "installer", "./cmd/perfeng-install")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOPROXY=off", "GOTOOLCHAIN=local", "GOFLAGS=-mod=readonly")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("restricted rebuild: %v %s", err, out)
	}
	return load(t, filepath.Join(dir, "installer"))
}

func digest(data []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(data)) }

func journeyPath(t *testing.T) string {
	t.Helper()
	file, supplied := os.LookupEnv("PERFENG_CHECK_JOURNEY")
	_, pr := os.LookupEnv("PERFENG_PR_EVENT")
	if !supplied && !pr {
		t.Skip("requires archived installed evidence")
	}
	if file == "" {
		t.Fatal("missing installed evidence path")
	}
	return file
}

func TestInstalledEvidence(t *testing.T) {
	file := journeyPath(t)
	raw := load(t, "../../../"+table)
	rows, err := parse(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	verifyEvidence(t, file, rows, raw)
}

func verifyEvidence(t *testing.T, file string, rows inventory, raw []byte) {
	t.Helper()
	checkBook(t)
	bin := load(t, os.Getenv("PERFENG_TEST_INSTALLER"))
	if !bytes.Equal(bin, rebuild(t, rows)) {
		t.Fatal("installed bytes differ from proposal-free build")
	}
	var proposals []string
	for _, id := range slices.Sorted(maps.Keys(rows)) {
		if rows[id][2] == "proposal-only" {
			proposals = append(proposals, id)
		}
	}
	book := load(t, "../../../docs/installer-runbook.md")
	report := load(t, file)
	revision := os.Getenv("PERFENG_JOURNEY_REVISION")
	if !sha.MatchString(revision) || (os.Getenv("PERFENG_PR_EVENT") != "" && revision != git(t, "rev-parse", "HEAD")) {
		t.Fatal("missing or inconsistent archive revision")
	}
	binaryHash, bookHash, tableHash := digest(bin), digest(book), digest(raw)
	valid := func(data []byte) bool { return validReport(data, revision, binaryHash, bookHash, tableHash, proposals) }
	if !valid(report) {
		t.Fatal("missing, stale or conflicting installed evidence")
	}
	for _, field := range []string{revision, "anonymous/receipt.json", "anonymous/approval.dsse.json", "ApprovalRestored", "HostOpened", "Restored", "vacancy refused", "checkout-ci-gateway", "Withdrawn", "Changed", "Expired", "TooOld", "SignerDenied", "HostMissing", "HostRestored", "ProofFailed"} {
		if valid(bytes.Replace(report, []byte(field), []byte("unrelated"), 1)) {
			t.Fatalf("missing or unchecked evidence %s", field)
		}
	}
	t.Logf("verified installer %s, book %s, two isolated sessions and holds %v", digest(bin), digest(book), proposals)
}

func validReport(raw []byte, revision, binary, book, inventoryHash string, proposals []string) bool {
	const success = `{"checked":"retained-release","descriptor":"sha256:8ff58be08a8630b4b597cda91ff03727f0817ad143f1204d7681a9c632cad46c","nextAction":"Check host vacancy","owner":"Infrastructure","result":"passed"}` + "\n"
	const missing = "perfeng-install retained-release refused [input-output]: Operations: restore anonymous/receipt.json from the original approved session. Verify source readability, the output path and transport availability. Operations: resolve before proceeding.\n"
	const held = "perfeng-install vacancy refused [invalid-input]: Go candidate route unavailable. Deploy: await the implementation and review of this operation.\n"
	type observation struct {
		Exit               int
		HostOpened         bool
		Output, Diagnostic string
	}
	refusal := func(code, reason string) observation {
		return observation{1, false, "", "perfeng-install retained-release refused [" + code + "]: " + reason + ". Operations: restore the current signed policy and complete approved release before retry.\n"}
	}
	denied := refusal("invalid-input", "policy denies release or signer or has an invalid revocation list")
	stale := refusal("policy-freshness", "policy outside freshness window")
	pass := observation{0, true, success, ""}
	session := struct {
		Baseline, Vacancy, Missing, Restored                              observation
		ApprovalMissing, ApprovalRestored                                 observation
		Withdrawn, Changed, Expired, TooOld, SignerDenied, PolicyRestored observation
		HostMissing, HostRestored, ProofFailed, ProofRestored             observation
		Proposals                                                         []string
	}{
		Baseline: pass, Vacancy: observation{1, false, "", held}, Missing: observation{1, false, "", missing}, Restored: pass,
		ApprovalMissing: observation{1, false, "", strings.Replace(missing, "receipt.json", "approval.dsse.json", 1)}, ApprovalRestored: pass,
		Withdrawn: denied, Changed: refusal("registry-refused", "retained records changed during proof verification"),
		Expired: stale, TooOld: stale, SignerDenied: denied, PolicyRestored: pass,
		HostMissing:  observation{1, false, "", "perfeng-install retained-release refused [checkout-host]: Infrastructure: stage kubectl v1.35.0 from the approved toolchain. Restore the stated host prerequisite and repeat preflight in a fresh shell.\n"},
		HostRestored: pass, ProofFailed: refusal("invalid-input", "offline provenance verification failed"), ProofRestored: pass,
		Proposals: proposals,
	}
	// The recorder emits canonical compact JSON. Exact comparison rejects
	// missing zero values, duplicate keys and additional success claims.
	want, err := json.Marshal(map[string]any{"revision": revision, "binary": binary, "book": book, "inventory": inventoryHash, "sessions": []any{session, session}})
	return err == nil && bytes.Equal(raw, want)
}
