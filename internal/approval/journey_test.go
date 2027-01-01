package approval_test

import (
	"crypto/ed25519"
	"github.com/stanimirivanov/perfeng-deploy/tests/witness"
	"os"
	"os/exec"
	"reflect"
	"regexp"
	"syscall"
	"testing"
	"time"
)

type observation struct {
	Exit               int
	HostOpened         bool
	Output, Diagnostic string
}

// Replace only the policy after initial selection, while the verifier
// executable is being read. Never use a sleep to guess when selection ran.
func replaceDuringProof(t *testing.T, cmd *exec.Cmd, session string, replacement []byte) error {
	dir := session + "/enrollment/"
	staged := cmd.Dir + "/replacement"
	must(t, os.WriteFile(staged, replacement, 0600))
	fd, err := syscall.InotifyInit1(syscall.IN_NONBLOCK | syscall.IN_CLOEXEC)
	must(t, err)
	defer syscall.Close(fd)
	_, err = syscall.InotifyAddWatch(fd, dir+"cosign-linux-amd64", syscall.IN_OPEN)
	must(t, err)
	must(t, cmd.Start())
	defer func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var event [4096]byte
		n, err := syscall.Read(fd, event[:])
		if n > 0 {
			break
		}
		if err != syscall.EAGAIN || time.Now().After(deadline) {
			t.Fatalf("no verifier open observed: %v", err)
		}
		time.Sleep(time.Millisecond)
	}
	must(t, os.Rename(staged, dir+"policy.dsse.json"))
	return cmd.Wait()
}

type journey struct {
	Slot                                                              int
	Last, Next, Later                                                 string
	Damage, Repaired, Permissions, Swap, Signature, Root              observation
	VerifierMissing, VerifierRestored                                 observation
	Setup, Launch, Interrupted                                        observation
	Baseline, Vacancy, Missing, Restored                              observation
	ApprovalMissing, ApprovalRestored                                 observation
	Withdrawn, Changed, Expired, TooOld, SignerDenied, PolicyRestored observation
	HostMissing, HostRestored, ProofFailed, ProofRestored             observation
	Proposals                                                         []string
}

func TestInstalled(t *testing.T) {
	bin, cosign := os.Getenv("PERFENG_TEST_INSTALLER"), os.Getenv("PERFENG_TEST_COSIGN")
	report := os.Getenv("PERFENG_JOURNEY")
	revision := os.Getenv("PERFENG_JOURNEY_REVISION")
	if report != "" && !regexp.MustCompile("^[0-9a-f]{40}$").MatchString(revision) {
		t.Fatal("paired evidence requires the archived commit SHA")
	}
	if bin == "" && cosign == "" && report == "" {
		t.Skip("requires installed binary and pinned native tools")
	}
	if bin == "" || cosign == "" {
		t.Fatal("incomplete installed tool selection")
	}
	digest := hash(read(t, bin))
	book := hash(read(t, "../../docs/installer-runbook.md"))
	inventory := hash(read(t, "../../docs/deployment-mechanisms.csv"))
	var runs []witness.Signed
	var keys []ed25519.PrivateKey
	if report != "" && !regexp.MustCompile("^[0-9a-f]{32}$").MatchString(os.Getenv("PERFENG_CHALLENGE")) {
		t.Fatal("missing external challenge")
	}
	run := func(slot int) journey {
		observed := witness.Signed{Observation: witness.Observation{Run: os.Getenv("PERFENG_CHALLENGE"), Slot: slot, Start: time.Now().UTC()}}
		decision, key := installedSession(t, bin, cosign, &observed.Observation)
		observed.End = time.Now().UTC()
		runs = append(runs, observed)
		keys = append(keys, key)
		return decision
	}
	first, second := run(1), run(2)
	if !reflect.DeepEqual(first, second) || hash(read(t, bin)) != digest {
		a, b := reflect.ValueOf(first), reflect.ValueOf(second)
		for i := 0; i < a.NumField(); i++ {
			if !reflect.DeepEqual(a.Field(i).Interface(), b.Field(i).Interface()) {
				t.Errorf("different %s (%s/%s)", a.Type().Field(i).Name, hash(encoded(t, a.Field(i).Interface())), hash(encoded(t, b.Field(i).Interface())))
			}
		}
		t.Fatal("installed sessions disagree")
	}
	if report != "" {
		first.Slot, second.Slot = 1, 2
		raw := encoded(t, map[string]any{"revision": revision, "binary": digest, "book": book, "inventory": inventory, "sessions": []journey{first, second}})
		for i := range runs {
			runs[i].Report = hash(raw)
			runs[i].Signature = ed25519.Sign(keys[i], encoded(t, runs[i].Observation))
		}
		save := func(path string, data []byte) {
			f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			must(t, err)
			_, err = f.Write(data)
			must(t, err)
			must(t, f.Close())
		}
		save(report+".runs", encoded(t, runs))
		save(report, raw)
	}
}
