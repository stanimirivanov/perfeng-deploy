package approval_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const subject = "sha256:8ff58be08a8630b4b597cda91ff03727f0817ad143f1204d7681a9c632cad46c"
const prefix = "ghcr.io/stanimirivanov/perfeng-deploy/releases@"
const fixture = "../../tests/fixtures/installer-provenance"

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func read(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	must(t, err)
	return b
}
func hash(b []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(b)) }

func installedSession(t *testing.T, bin, cosign string) journey {
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0700))
	kubectl, err := exec.LookPath("kubectl")
	must(t, err)
	tool := filepath.Join(dir, "kubectl")
	must(t, os.WriteFile(tool, read(t, kubectl), 0700))
	watch, err := syscall.InotifyInit1(syscall.IN_NONBLOCK | syscall.IN_CLOEXEC)
	must(t, err)
	defer syscall.Close(watch)
	_, err = syscall.InotifyAddWatch(watch, tool, syscall.IN_OPEN)
	must(t, err)
	session := filepath.Join(dir, "session")
	layout := session + "/anonymous/layout/"
	must(t, os.MkdirAll(session+"/enrollment", 0700))
	must(t, os.MkdirAll(layout+"blobs/sha256", 0700))
	write := func(name string, b []byte) { must(t, os.WriteFile(session+"/"+name, b, 0600)) }
	for _, name := range []string{"descriptor.json", "oci-layout", "index.json"} {
		write("anonymous/layout/"+name, read(t, fixture+"/layout/"+name))
	}
	blobs, err := os.ReadDir(fixture + "/layout/blobs/sha256")
	must(t, err)
	for _, f := range blobs {
		write("anonymous/layout/blobs/sha256/"+f.Name(), read(t, fixture+"/layout/blobs/sha256/"+f.Name()))
	}
	descriptor := read(t, layout+"descriptor.json")
	if hash(descriptor) != subject {
		t.Fatal("wrong fixture")
	}
	root := read(t, fixture+"/trusted-root.json")
	write("enrollment/trusted-root.json", root)
	write("enrollment/cosign-linux-amd64", read(t, cosign))
	_, key, err := ed25519.GenerateKey(nil)
	must(t, err)
	type doc = map[string]any
	var withdrawn, changed, signerDenied, tooOld, expired []byte
	seed := func(fault string) map[string][]byte {
		proofBytes := read(t, fixture+"/provenance.json")
		if fault == "forged" {
			var evidence doc
			must(t, json.Unmarshal(proofBytes, &evidence))
			evidence["dsseEnvelope"].(doc)["signatures"].([]any)[0].(doc)["sig"] = "Zm9yZ2Vk"
			proofBytes = encoded(t, evidence)
		}
		put := func(b []byte, media string) doc {
			d := hash(b)
			write("anonymous/layout/blobs/sha256/"+d[7:], b)
			return doc{"digest": d, "size": len(b), "mediaType": media}
		}
		const bundleType = "application/vnd.dev.sigstore.bundle.v0.3+json"
		const manifest = "application/vnd.oci.image.manifest.v1+json"
		config := put([]byte("{}"), "application/vnd.oci.empty.v1+json")
		// ORAS can omit artifactType on the empty config.
		layer := put(proofBytes, bundleType)
		p := put(encoded(t, doc{"schemaVersion": 2, "mediaType": manifest, "artifactType": bundleType, "config": config, "layers": []doc{layer}, "subject": put(descriptor, manifest)}), manifest)
		bundle := prefix + p["digest"].(string)
		now := time.Now().UTC().Truncate(time.Second)
		stamp := now.Format(time.RFC3339)
		decision := signed(t, key, "application/vnd.perfeng.approval.v1+json", doc{"project": "perfeng", "descriptor": prefix + subject, "bundle": bundle, "approvedAt": now.Add(-25 * time.Hour).Format(time.RFC3339)})
		if fault == "signature" {
			decision = signed(t, ed25519.NewKeyFromSeed(make([]byte, 32)), "application/vnd.perfeng.approval.v1+json", doc{"project": "perfeng", "descriptor": prefix + subject, "bundle": bundle, "approvedAt": stamp})
		}
		commit, objects := proof(t, "perfeng", subject, decision)
		policy := doc{"project": "perfeng", "version": 1, "issuedAt": stamp, "expiresAt": now.Add(time.Hour).Format(time.RFC3339), "approvalCommit": commit, "issuer": "https://issuer.example", "signer": "builder@perfeng.invalid", "trustedRootDigest": hash(root), "deniedReleases": []string{}, "deniedSigners": []string{}}
		if fault == "swap" {
			bundle = prefix + subject
		}
		records := map[string][]byte{
			"enrollment/enrollment.json":         encoded(t, doc{"project": "perfeng", "minimumVersion": 1, "package": strings.TrimSuffix(prefix, "@"), "operationsKey": []byte(key.Public().(ed25519.PublicKey))}),
			"enrollment/policy.dsse.json":        signed(t, key, "application/vnd.perfeng.policy.v1+json", policy),
			"anonymous/approval.dsse.json":       decision,
			"anonymous/approval-membership.json": encoded(t, doc{"objects": objects}),
			"anonymous/receipt.json":             fmt.Appendf(nil, "{\n  \"bundle\": \"%s\",\n  \"descriptor\": \"%s\"\n}\n", bundle, prefix+subject),
		}
		if fault == "" {
			sign := func() []byte { return signed(t, key, "application/vnd.perfeng.policy.v1+json", policy) }
			policy["version"] = 2
			changed = sign()
			policy["deniedReleases"] = []string{subject}
			withdrawn = sign()
			policy["deniedReleases"] = []string{}
			policy["deniedSigners"] = []string{"builder@perfeng.invalid"}
			signerDenied = sign()
			policy["deniedSigners"] = []string{}
			policy["issuedAt"] = now.Add(-24 * time.Hour).Format(time.RFC3339)
			tooOld = sign()
			policy["issuedAt"] = now.Add(-time.Hour).Format(time.RFC3339)
			policy["expiresAt"] = stamp
			expired = sign()
		}
		for name, b := range records {
			write(name, b)
		}
		return records
	}
	records := seed("")
	var duringProof func(*exec.Cmd) error
	check := func(want string, options ...string) observation {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), bin, append([]string{"preflight", session}, options...)...)
		cmd.Dir = dir
		cmd.Env = []string{"PATH=" + dir}
		var out, diag bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &diag
		run := (*exec.Cmd).Run
		if duringProof != nil {
			run = duringProof
		}
		err := run(cmd)
		if cmd.ProcessState == nil {
			t.Fatal(err)
		}
		var events [4096]byte
		n, readErr := syscall.Read(watch, events[:])
		if readErr != nil && readErr != syscall.EAGAIN {
			t.Fatal(readErr)
		}
		if (n > 0) != (want == "") {
			t.Fatalf("unexpected kubectl open for %q, event bytes %d: %s", want, n, diag.String())
		}
		if want == "" {
			var got map[string]string
			if err != nil || json.Unmarshal(out.Bytes(), &got) != nil || len(got) != 5 || got["descriptor"] != subject || got["result"] != "passed" || got["checked"] != "retained-release" || got["owner"] != "Infrastructure" || got["nextAction"] != "Check host vacancy" || diag.Len() != 0 {
				t.Fatalf("installed control: %v %s %s", err, out.String(), diag.String())
			}
		} else if cmd.ProcessState.ExitCode() != 1 || out.Len() != 0 || !strings.Contains(diag.String(), want) {
			t.Fatalf("expected %s: %v %s %s", want, err, out.String(), diag.String())
		}
		for name, b := range records {
			if !bytes.Equal(b, read(t, session+"/"+name)) {
				t.Fatal("record changed", name)
			}
		}
		return observation{cmd.ProcessState.ExitCode(), n > 0, out.String(), diag.String()}
	}
	originalSession := snapshot(t, session)
	result := journey{Baseline: check("")}
	const policyFile = "enrollment/policy.dsse.json"
	current := records[policyFile]
	replace := func(policy []byte, want string) observation {
		records[policyFile] = policy
		duringProof = func(cmd *exec.Cmd) error {
			return replaceDuringProof(t, cmd, session, policy)
		}
		got := check(want)
		duringProof = nil
		write(policyFile, current)
		records[policyFile] = current
		return got
	}
	result.Withdrawn = replace(withdrawn, "[invalid-input]: policy denies release or signer")
	result.Changed = replace(changed, "[registry-refused]: retained records changed")
	retry := func(policy []byte, want string) observation {
		write(policyFile, policy)
		records[policyFile] = policy
		return check(want)
	}
	result.Expired = retry(expired, "[policy-freshness]")
	result.TooOld = retry(tooOld, "[policy-freshness]")
	result.SignerDenied = retry(signerDenied, "[invalid-input]: policy denies release or signer")
	write(policyFile, current)
	records[policyFile] = current
	result.PolicyRestored = check("")
	result.Vacancy = check("vacancy refused [invalid-input]: Go candidate route unavailable.", "--fresh-target", "perfeng/test-disposable")
	result.Proposals = proposalHolds(t, bin, session)
	withhold := func(name string) (observation, observation) {
		original := records[name]
		must(t, os.Rename(session+"/"+name, dir+"/withheld"))
		delete(records, name)
		missing := check("[input-output]: Operations: restore " + name)
		must(t, os.Rename(dir+"/withheld", session+"/"+name))
		records[name] = original
		return missing, check("")
	}
	result.Missing, result.Restored = withhold("anonymous/receipt.json")
	result.ApprovalMissing, result.ApprovalRestored = withhold("anonymous/approval.dsse.json")
	if snapshot(t, session) != originalSession {
		t.Fatal("session changed during paired control")
	}
	must(t, os.Rename(tool, tool+".held"))
	result.HostMissing = check("[checkout-host]: Infrastructure: stage kubectl v1.35.0")
	must(t, os.Rename(tool+".held", tool))
	result.HostRestored = check("")
	member := "anonymous/layout/blobs/sha256/" + subject[7:]
	write(member, append(descriptor, ' '))
	check("[bundle-integrity]")
	write(member, descriptor)
	check("")
	must(t, os.Chmod(session, 0755))
	check("[checkout-host]")
	must(t, os.Chmod(session, 0700))
	records = seed("swap")
	check("[registry-refused]")
	records = seed("signature")
	check("[invalid-input]: invalid Operations signature")
	records = seed("")
	write("enrollment/trusted-root.json", []byte("{}"))
	check("[registry-refused]")
	write("enrollment/trusted-root.json", root)
	records = seed("forged")
	result.ProofFailed = check("[invalid-input]: offline provenance verification failed")
	records = seed("")
	result.ProofRestored = check("")
	return result
}
