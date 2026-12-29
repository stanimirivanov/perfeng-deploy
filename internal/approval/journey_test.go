package approval_test

import (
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
	first := installedSession(t, bin, cosign)
	second := installedSession(t, bin, cosign)
	if !reflect.DeepEqual(first, second) || hash(read(t, bin)) != digest {
		t.Fatal("installed sessions disagree")
	}
	if report != "" {
		f, err := os.OpenFile(report, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		must(t, err)
		_, err = f.Write(encoded(t, map[string]any{"revision": revision, "binary": digest, "book": book, "inventory": inventory, "sessions": []journey{first, second}}))
		must(t, err)
		must(t, f.Close())
	}
}
