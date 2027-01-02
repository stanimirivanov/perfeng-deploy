package approval_test

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Start with public evidence and independent synthetic authority only.
// The installer must create the receipt, membership copy and full layout.
func TestInstalledBootstrap(t *testing.T) {
	bin, cosign := os.Getenv("PERFENG_TEST_INSTALLER"), os.Getenv("PERFENG_TEST_COSIGN")
	if bin == "" && cosign == "" {
		t.Skip("requires installed binary and pinned native tools")
	}
	const current = "sha256:155758461c94d72cff9477c69278324c809ede1858c92d9eee8133c187d6eea5"
	const revision = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	type doc = map[string]any
	var observations []doc
	exe := read(t, bin)
	// Instrumented coverage builds are never accepted as qualification evidence.
	if os.Getenv("PERFENG_COVERDIR") == "" {
		reference := t.TempDir() + "/reference"
		build := exec.CommandContext(t.Context(), "go", "build", "-trimpath", "-buildvcs=false", "-o", reference, "../../cmd/perfeng-install")
		build.Env = append(os.Environ(), "GOPROXY=off", "GOWORK=off")
		if output, e := build.CombinedOutput(); e != nil {
			t.Fatalf("independent build: %v %s", e, output)
		}
		if !bytes.Equal(exe, read(t, reference)) {
			t.Fatal("installer differs from independent build")
		}
	}
	const authority = "7b47cd15297e49f1f0088ba22bd06e1168a34d8c09466bbf4b3f42eb976425a4"
	for _, scenario := range []struct{ label, folder, descriptor, root string }{
		{"historical", "installer-provenance", subject, "3f90aa36f6cd59b0a2ea05312440e2283d13adcc2500b754626f28bed9992f94"},
		{"writable", "bootstrap-writable", "sha256:34d7e8ee463e83eabd31e9114291060cb033914bd90a468a03435069f77fd50a", "4c40fa3aab53e7cd9fa647debf3583b90ea7f3244bc804d167f0fbc85e14fd66"},
		{"clean", "bootstrap", current, authority},
		{"recovery", "bootstrap", current, authority},
	} {
		fixture := "../../tests/fixtures/" + scenario.folder
		selected := scenario.descriptor
		session := t.TempDir()
		must(t, os.Chmod(session, 0700))
		must(t, os.Mkdir(session+"/enrollment", 0700))
		must(t, os.Mkdir(session+"/distribution", 0700))
		must(t, os.Mkdir(session+"/distribution/layout", 0700))
		must(t, os.CopyFS(session+"/distribution/layout", os.DirFS(fixture+"/layout")))
		must(t, filepath.Walk(session+"/distribution", func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if info.IsDir() {
				return os.Chmod(path, 0700)
			}
			return os.Chmod(path, 0600)
		}))
		write := func(name string, b []byte) { must(t, os.WriteFile(session+"/"+name, b, 0600)) }
		descriptor := read(t, fixture+"/layout/descriptor.json")
		if hash(descriptor) != selected {
			t.Fatal("unexpected signed descriptor")
		}
		root := read(t, fixture+"/trusted-root.json")
		if hash(root) != "sha256:"+scenario.root {
			t.Fatal("unreviewed fixture authority")
		}
		write("enrollment/trusted-root.json", root)
		write("enrollment/cosign-linux-amd64", read(t, cosign))
		put := func(raw []byte, media string) doc {
			id := hash(raw)
			write("distribution/layout/blobs/sha256/"+id[7:], raw)
			return doc{"digest": id, "size": len(raw), "mediaType": media}
		}
		const bundleType = "application/vnd.dev.sigstore.bundle.v0.3+json"
		const manifest = "application/vnd.oci.image.manifest.v1+json"
		proofDoc := put(encoded(t, doc{"schemaVersion": 2, "mediaType": manifest, "artifactType": bundleType, "config": put([]byte("{}"), "application/vnd.oci.empty.v1+json"), "layers": []doc{put(read(t, fixture+"/provenance.json"), bundleType)}, "subject": put(descriptor, manifest)}), manifest)
		bundle := prefix + proofDoc["digest"].(string)
		public, key, err := ed25519.GenerateKey(nil)
		must(t, err)
		now := time.Now().UTC().Truncate(time.Second)
		decision := signed(t, key, "application/vnd.perfeng.approval.v1+json", doc{"project": "perfeng", "descriptor": prefix + selected, "bundle": bundle, "approvedAt": now.Format(time.RFC3339)})
		commit, objects := proof(t, "perfeng", selected, decision)
		policy := doc{"project": "perfeng", "version": 1, "issuedAt": now.Format(time.RFC3339), "expiresAt": now.Add(time.Hour).Format(time.RFC3339), "approvalCommit": commit, "issuer": "https://issuer.example", "signer": "builder@perfeng.invalid", "trustedRootDigest": hash(root), "deniedReleases": []string{}, "deniedSigners": []string{}}
		write("enrollment/enrollment.json", encoded(t, doc{"project": "perfeng", "minimumVersion": 1, "package": strings.TrimSuffix(prefix, "@"), "operationsKey": []byte(public)}))
		write("enrollment/policy.dsse.json", signed(t, key, "application/vnd.perfeng.policy.v1+json", policy))
		write("distribution/approval.dsse.json", decision)
		write("distribution/approval-membership.json", encoded(t, doc{"objects": objects}))
		book := read(t, "../../docs/installer-runbook.md")
		if hash(book) != "sha256:b12afbf8db231a3eaf9645809adb630bc19a33dcff0f70d64d0c53b8b2a87d90" {
			t.Fatal("unreviewed operator book")
		}
		write("distribution/book.md", book)
		pins := doc{"descriptor": prefix + selected, "bundle": bundle, "builder": "builder@perfeng.invalid", "revision": revision, "installer": hash(exe), "installerBytes": len(exe), "book": hash(book), "bookBytes": len(book), "source": "distribution", "platform": "linux/amd64"}
		write("selection.json", encoded(t, pins))
		tool, err := exec.LookPath("kubectl")
		must(t, err)
		evidence := os.Getenv("PERFENG_BOOTSTRAP_EVIDENCE")
		run := func(label, operation string, want string) {
			t.Helper()
			args := []string{operation, session}
			if operation == "acquire-approved" {
				args = append(args, selected, "--anonymous")
			}
			cmd := exec.CommandContext(t.Context(), bin, args...)
			cmd.Dir = filepath.Dir(tool)
			installedEnv(t, cmd)
			if dir := os.Getenv("PERFENG_COVERDIR"); dir != "" {
				// Give every invocation an independently inventoried case name.
				child := strings.TrimPrefix(cmd.Env[len(cmd.Env)-1], "GOCOVERDIR=")
				must(t, os.WriteFile(filepath.Join(child, "bootstrap-case"), []byte(label), 0600))
			}
			var out, diag bytes.Buffer
			cmd.Stdout = &out
			cmd.Stderr = &diag
			if label == "lost-output" {
				full, e := os.OpenFile("/dev/full", os.O_WRONLY, 0)
				must(t, e)
				defer full.Close()
				cmd.Stdout = full
			}
			trace := t.TempDir() + "/trace"
			if evidence != "" {
				tracer, e := exec.LookPath("strace")
				must(t, e)
				opts := []string{tracer, "-f", "-q", "-s", "256", "-o", trace, "-e", "trace=execve,connect,sendto,renameat2,fsync,openat,openat2"}
				switch label {
				case "before-rename":
					opts = append(opts, "-e", "inject=renameat2:error=EIO")
				case "storage":
					opts = append(opts, "-e", "inject=fsync:error=ENOSPC")
				}
				cmd.Path = tracer
				cmd.Args = append(append(opts, "--"), cmd.Args...)
			}
			err := cmd.Run()
			if evidence != "" {
				raw := string(read(t, trace))
				if !strings.HasSuffix(raw, "+++\n") || strings.Contains(raw, "connect(") || strings.Contains(raw, "sendto(") || strings.Contains(raw, "control-plane-image-reader") || operation != "preflight" && strings.Contains(raw, "/kubectl\"") {
					t.Fatalf("unexpected effects or incomplete trace for %s", label)
				}
				proofs := strings.Count(raw, `execve("/proc/self/fd/`)
				if strings.Count(raw, "execve(") != 1+proofs || strings.Count(raw, `execve("`+bin+`"`) != 1 {
					t.Fatalf("unexpected executable for %s", label)
				}
				observations = append(observations, doc{"case": label, "exit": cmd.ProcessState.ExitCode(), "renames": strings.Count(raw, "renameat2("), "proofs": proofs, "injected": strings.Contains(raw, "INJECTED"), "syncs": strings.Count(raw, "fsync(")})
			}
			if label == "lost-output" {
				if err == nil || diag.String() != "perfeng-install acquire-approved refused [input-output]: discard incomplete output, restore stdout and recheck the committed acquisition.\n" {
					t.Fatal("missing failed output refusal", err, diag.String())
				}
				return
			}
			if strings.HasPrefix(want, "[") {
				if err == nil || cmd.ProcessState.ExitCode() != 1 || out.Len() != 0 || diag.String() != "perfeng-install acquire-approved refused "+want+": preserve the session and reconcile any staged or committed result with Deploy before retry.\n" {
					t.Fatalf("expected refusal %s: %v %q %q", want, err, out.String(), diag.String())
				}
			} else if err != nil || out.String() != want+"\n" || diag.Len() != 0 {
				t.Fatalf("%s: %v %q %q", operation, err, out.String(), diag.String())
			}
		}
		const result = `{"checked":"acquire-approved","descriptor":"` + current + `","nextAction":"Run retained preflight","owner":"Deploy","result":"passed"}`
		const accepted = `{"checked":"retained-release","descriptor":"` + current + `","nextAction":"Check host vacancy","owner":"Infrastructure","result":"passed"}`
		switch scenario.label {
		case "historical", "writable":
			run(scenario.label, "acquire-approved", "[bundle-integrity]")
			if _, e := os.Lstat(session + "/anonymous"); !os.IsNotExist(e) {
				t.Fatal("published refused distribution")
			}
			continue
		case "clean":
			run("clean", "acquire-approved", result)
			run("fresh", "preflight", accepted)
			continue
		}
		write("distribution/book.md", []byte("altered"))
		run("book", "acquire-approved", "[bundle-integrity]")
		if _, err := os.Lstat(session + "/anonymous"); !os.IsNotExist(err) {
			t.Fatal("refusal exposed acquisition")
		}
		write("distribution/book.md", book)
		for _, name := range []string{"builder", "installer", "source", "descriptor", "bundle"} {
			old := pins[name]
			pins[name] = "other"
			write("selection.json", encoded(t, pins))
			run(name, "acquire-approved", "[bundle-integrity]")
			pins[name] = old
		}
		write("selection.json", []byte(`{"book":1,"book":2}`))
		run("duplicate", "acquire-approved", "[duplicate-json-field]")
		write("selection.json", encoded(t, pins))
		write("distribution/approval-membership.json", []byte("{}"))
		run("membership", "acquire-approved", "[invalid-input]")
		write("distribution/approval-membership.json", encoded(t, doc{"objects": objects}))
		write("enrollment/policy.dsse.json", []byte("!"))
		run("json", "acquire-approved", "[invalid-json]")
		policy["deniedReleases"] = []string{selected}
		write("enrollment/policy.dsse.json", signed(t, key, "application/vnd.perfeng.policy.v1+json", policy))
		run("withdrawn", "acquire-approved", "[invalid-input]")
		policy["deniedReleases"] = []string{}
		policy["issuedAt"] = now.Add(-24 * time.Hour).Format(time.RFC3339)
		write("enrollment/policy.dsse.json", signed(t, key, "application/vnd.perfeng.policy.v1+json", policy))
		run("expired", "acquire-approved", "[policy-freshness]")
		policy["issuedAt"] = now.Format(time.RFC3339)
		write("enrollment/policy.dsse.json", signed(t, key, "application/vnd.perfeng.policy.v1+json", policy))
		must(t, os.Mkdir(session+"/.acquiring", 0700))
		run("orphan", "acquire-approved", "[registry-refused]")
		must(t, os.Remove(session+"/.acquiring"))
		if evidence != "" {
			for _, tc := range []struct{ name, code string }{{"storage", "[input-output]"}, {"before-rename", "[registry-refused]"}} {
				run(tc.name, "acquire-approved", tc.code)
				if _, err := os.Lstat(session + "/anonymous"); !os.IsNotExist(err) {
					t.Fatal("interruption published a result")
				}
				must(t, os.Rename(session+"/.acquiring", session+"/held-"+tc.name))
			}
		}
		// Each failed staging attempt stays private. The independent fixture owner
		// quarantines it after observing the absence of a committed acquisition.
		for _, fault := range []string{"member", "missing-proof", "root", "revision"} {
			switch fault {
			case "member":
				write("distribution/layout/blobs/sha256/"+selected[7:], []byte("{}"))
			case "missing-proof":
				must(t, os.Rename(session+"/distribution/layout/blobs/sha256/"+proofDoc["digest"].(string)[7:], session+"/saved-proof"))
			case "root":
				write("enrollment/trusted-root.json", []byte("{}"))
			case "revision":
				pins["revision"] = strings.Repeat("b", 40)
				write("selection.json", encoded(t, pins))
			}
			want := "[bundle-integrity]"
			if fault == "missing-proof" {
				want = "[input-output]"
			}
			if fault == "root" {
				want = "[registry-refused]"
			}
			run(fault, "acquire-approved", want)
			if _, e := os.Lstat(session + "/anonymous"); !os.IsNotExist(e) {
				t.Fatal("failed acquisition published")
			}
			must(t, os.Rename(session+"/.acquiring", session+"/held-"+fault))
			switch fault {
			case "member":
				write("distribution/layout/blobs/sha256/"+selected[7:], descriptor)
			case "missing-proof":
				must(t, os.Rename(session+"/saved-proof", session+"/distribution/layout/blobs/sha256/"+proofDoc["digest"].(string)[7:]))
			case "root":
				write("enrollment/trusted-root.json", root)
			case "revision":
				pins["revision"] = revision
				write("selection.json", encoded(t, pins))
			}
		}
		run("lost-output", "acquire-approved", "")
		receipt := session + "/anonymous/receipt.json"
		before, err := os.Stat(receipt)
		must(t, err)
		write("anonymous/extra", []byte("unexplained"))
		run("extra", "acquire-approved", "[registry-refused]")
		must(t, os.Remove(session+"/anonymous/extra"))
		must(t, os.Chmod(receipt, 0644))
		run("mode", "acquire-approved", "[registry-refused]")
		must(t, os.Chmod(receipt, 0600))
		must(t, os.Rename(session+"/distribution/layout", session+"/offline-source-held"))
		run("recovery", "acquire-approved", result)
		after, err := os.Stat(receipt)
		must(t, err)
		if !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
			t.Fatal("replaced original receipt")
		}
		run("consumer", "preflight", accepted)
		write("anonymous/receipt.json", []byte("{}"))
		run("conflict", "acquire-approved", "[registry-refused]")
		if string(read(t, receipt)) != "{}" {
			t.Fatal("overwrote conflicting acquisition")
		}
		if evidence != "" {
			if os.Getenv("PERFENG_COVERDIR") != "" {
				t.Fatal("instrumented evidence")
			}
			report := doc{"authority": hash(public), "revision": os.Getenv("PERFENG_JOURNEY_REVISION"), "mode": os.Getenv("CGO_ENABLED"), "challenge": os.Getenv("PERFENG_CHALLENGE"), "installer": hash(exe), "book": hash(book), "descriptor": selected, "observations": observations}
			f, e := os.OpenFile(evidence, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			must(t, e)
			_, e = f.Write(encoded(t, report))
			must(t, e)
			must(t, f.Close())
		}
	}
}
