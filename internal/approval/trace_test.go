package approval_test

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stanimirivanov/perfeng-deploy/tests/witness"
)

func observedRun(t *testing.T, run *witness.Observation, cmd *exec.Cmd, operation, fault string, invoke func(*exec.Cmd) error) error {
	t.Helper()
	defer func() {
		if cmd.Stdout.(*capture).overflow || cmd.Stderr.(*capture).overflow {
			t.Fatal("installed output exceeds budget")
		}
	}()
	if invoke == nil {
		invoke = (*exec.Cmd).Run
	}
	if os.Getenv("PERFENG_JOURNEY") == "" {
		return invoke(cmd)
	}
	trace := t.TempDir() + "/trace"
	bin := cmd.Path
	tracer, err := exec.LookPath("strace")
	must(t, err)
	args := []string{tracer, "-q", "-ff", "-y", "-s", "256", "-o", trace, "-e", "signal=SIGKILL", "-e", "trace=%file,%network,setsid,waitid,wait4,write,writev,pwrite64,pwritev,pwritev2,ftruncate,fchmod,fchown,copy_file_range,sendfile,splice,io_uring_setup"}
	if operation == "preflight" || operation == "host-missing" {
		args = append(args, "--seccomp-bpf")
	}
	switch fault {
	case "setup":
		args = append(args, "-e", "inject=mkdirat:error=EACCES")
	case "launch":
		args = append(args, "-e", "inject=setsid:error=EPERM")
	case "interrupt":
		args = append(args, "-e", "inject=execve:delay_exit=500ms")
		invoke = func(c *exec.Cmd) error { return interruptProof(t, c, trace) }
	}
	cmd.Path = tracer
	cmd.Args = append(append(args, "--"), cmd.Args...)
	err = invoke(cmd)
	if cmd.ProcessState == nil {
		t.Fatal("trace unavailable")
	}
	files, e := filepath.Glob(trace + ".*")
	must(t, e)
	var data []byte
	for _, name := range files {
		info, err := os.Lstat(name)
		must(t, err)
		if !info.Mode().IsRegular() || info.Size() > int64((8<<20)-len(data)) {
			t.Fatal("trace budget exhausted")
		}
		thread := read(t, name)
		if len(thread) == 0 || !bytes.HasSuffix(thread, []byte("+++\n")) {
			t.Fatal("incomplete trace")
		}
		// A just-cloned runtime thread can exit with its parent before
		// strace observes even one syscall entry. Only accept that exact
		// empty-thread marker with a matching normal terminal status.
		if string(thread) == fmt.Sprintf("???( <unfinished ...>\n+++ exited with %d +++\n", cmd.ProcessState.ExitCode()) {
			continue
		}
		if bytes.Contains(thread, []byte(`execve("/proc/self/fd/`)) {
			terminal := "+++ exited with 0 +++\n"
			if fault == "interrupt" {
				terminal = "+++ killed by SIGKILL +++\n"
			} else if cmd.ProcessState.ExitCode() == 1 && operation == "proof-failure" {
				terminal = "+++ exited with 1 +++\n"
			}
			if !bytes.HasSuffix(thread, []byte(terminal)) {
				t.Fatal("unexpected verifier termination", operation)
			}
		}
		data = append(data, thread...)
	}
	call, e := inspectTrace(data, bin, operation, cmd.ProcessState.ExitCode())
	if e != nil {
		t.Fatalf("%s observation %d: %s", operation, len(run.Calls)+1, e)
	}
	run.Calls = append(run.Calls, call)
	return err
}

// Use the process handle only after the trace identifies a child of this
// invocation and /proc confirms the private, unlinked verifier executable.
func interruptProof(t *testing.T, cmd *exec.Cmd, trace string) error {
	must(t, cmd.Start())
	defer func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	for until := time.Now().Add(45 * time.Second); time.Now().Before(until); {
		files, err := filepath.Glob(trace + ".*")
		must(t, err)
		for _, name := range files {
			pid, err := strconv.Atoi(strings.TrimPrefix(name, trace+"."))
			must(t, err)
			p, err := os.FindProcess(pid)
			if err != nil {
				continue
			}
			exe, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
			// A trace stream can still be buffered at the exec stop. Verify
			// the live tracer relationship and inherited proof descriptors.
			if !strings.HasPrefix(exe, "/tmp/perfeng-proof-") || !strings.HasSuffix(exe, "/0 (deleted)") {
				p.Release()
				continue
			}
			status, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
			proof, _ := os.Readlink(fmt.Sprintf("/proc/%d/fd/4", pid))
			if bytes.Contains(status, []byte(fmt.Sprintf("\nTracerPid:\t%d\n", cmd.Process.Pid))) && proof == filepath.Dir(exe)+"/2 (deleted)" {
				must(t, p.Kill())
				p.Release()
				err := cmd.Wait()
				// Some strace versions report the injected delay racing
				// the observed SIGKILL on their own stderr. Exclude only
				// that exact tracer message for this child handle.
				diagnostic := cmd.Stderr.(*capture)
				warning := fmt.Sprintf("%s: dispatch_event: pid %d has delayed wait data set already\n", cmd.Path, pid)
				if bytes.HasPrefix(diagnostic.Bytes(), []byte(warning)) {
					diagnostic.Next(len(warning))
				}
				return err
			}
			p.Release()
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("no verifier child")
	return nil
}

// Trace every descendant, including denied attempts and transient writes.
// Only summarize the transcript. It can contain private paths and file data.
var (
	tmpName   = regexp.MustCompile(`/tmp/perfeng-proof-[0-9]+`)
	writable  = regexp.MustCompile(`O_(CREAT|TRUNC|WRONLY|RDWR|TMPFILE|APPEND)`)
	allowedFD = regexp.MustCompile(`^write\([0-9]+<(pipe:\[[0-9]+\]|anon_inode:\[eventfd\]|/tmp/#[0-9]+)>`)
)

func inspectTrace(data []byte, bin, operation string, exit int) (witness.Call, error) {
	c := witness.Call{Operation: operation, Exit: exit, Trace: hash(data), Proof: "none"}
	bad := func(reason string) (witness.Call, error) {
		return c, fmt.Errorf("unsafe or incomplete trace (%s)", reason)
	}
	var started, verifier, ok, rejected, setup, launch, interrupted, cleaned, lookup bool
	var tmp string
	var reads [3]bool
	// Thread files can be interleaved in any order. Identify the one
	// permissible private scratch directory by its creation syscall.
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	for _, line := range lines {
		if strings.HasPrefix(line, "mkdirat(") {
			if tmp != "" {
				return bad("extra directory")
			}
			tmp = tmpName.FindString(line)
			if tmp == "" || !strings.Contains(line, "\""+tmp+"\", 0700)") {
				return bad("directory")
			}
		}
	}
	for _, line := range lines {
		name, _, _ := strings.Cut(line, "(")
		switch name {
		case "execve":
			if !strings.Contains(line, ") = 0") {
				return bad("exec")
			}
			if strings.HasPrefix(line, "execve("+strconv.Quote(bin)+", ") && !started {
				started = true
				continue
			}
			const argv = `["cosign", "verify-blob-attestation", "--offline", "--type", "slsaprovenance1", "--new-bundle-format", "--trusted-root", "/proc/self/fd/3", "--bundle", "/proc/self/fd/4", "--certificate-identity", "builder@perfeng.invalid", "--certificate-oidc-issuer", "https://issuer.example", "/proc/self/fd/5"]`
			if verifier || !strings.HasPrefix(line, `execve("/proc/self/fd/`) || !strings.Contains(line, argv) {
				return bad("unexpected child")
			}
			verifier = true
		case "openat", "open":
			if strings.Contains(line, `/kubectl"`) || strings.Contains(line, `"kubectl"`) || strings.Contains(line, "/kubectl>") {
				lookup = true
			}
			if writable.MatchString(line) {
				if strings.Contains(line, `"/tmp", O_RDWR|O_EXCL|O_CLOEXEC|O_TMPFILE`) {
					continue
				}
				if tmp == "" || !strings.Contains(line, `"`+tmp+"/") || strings.Contains(line, "..") {
					return bad("writable open")
				}
			}
			if strings.Contains(line, "/kubectl>") && !strings.Contains(line, "O_PATH") {
				c.Host = true
			}
			for i := range reads {
				if tmp != "" && strings.Contains(line, fmt.Sprintf(`"/proc/self/fd/%d"`, i+3)) && strings.Contains(line, fmt.Sprintf("<%s/%d>", tmp, i+1)) {
					reads[i] = true
				}
			}
		case "write":
			if !allowedFD.MatchString(line) && (tmp == "" || !strings.Contains(strings.SplitN(line, ",", 2)[0], "<"+tmp+"/")) {
				return bad("write")
			}
			if strings.HasPrefix(line, "write(2<pipe:") {
				if strings.Contains(line, `"Verified OK\n"`) {
					ok = true
				}
				if strings.Contains(line, `"Error: failed to verify log inclusion: transparency log signature does not match\n"`) {
					rejected = true
				}
			}
		case "mkdirat":
			setup = strings.Contains(line, "EACCES") && strings.Contains(line, "INJECTED")
		case "unlinkat":
			if tmp == "" || !(strings.Contains(line, `"`+tmp+`"`) || strings.Contains(line, `"`+tmp+"/")) || strings.Contains(line, "..") {
				return bad("unlink")
			}
			if strings.Contains(line, `"`+tmp+`", AT_REMOVEDIR) = 0`) {
				cleaned = true
			}
		case "setsid":
			launch = strings.Contains(line, "EPERM") && strings.Contains(line, "INJECTED")
		case "faccessat", "faccessat2", "access", "newfstatat", "lstat", "stat", "statx", "readlink", "readlinkat":
			if strings.Contains(line, `/kubectl"`) || strings.Contains(line, `"kubectl"`) {
				lookup = true
			}
		case "statfs", "fstatfs", "chdir", "getcwd", "waitid", "wait4":
		default:
			if line == "+++ killed by SIGKILL +++" {
				interrupted = true
				continue
			}
			if !strings.HasPrefix(line, "+++ exited with ") {
				return bad("unapproved syscall")
			}
		}
	}
	if !started || lookup != (c.Host || operation == "host-missing") || tmp != "" && !setup && !cleaned {
		return bad("installer, host or cleanup")
	}
	switch {
	case setup && !verifier && !launch:
		c.Proof = "setup"
	case launch && !verifier && !setup:
		c.Proof = "launch"
	case verifier && !setup && !launch:
		switch {
		case interrupted && !ok && !rejected:
			c.Proof = "interrupted"
		case reads == [3]bool{true, true, true} && !interrupted && ok != rejected:
			c.Proof = "verified"
			if rejected {
				c.Proof = "rejected"
			}
		default:
			return bad("verifier result")
		}
	case tmp != "" || interrupted || setup || launch:
		return bad("unattributed proof")
	}
	return c, nil
}

func TestEffectObserver(t *testing.T) {
	const start = "execve(\"/installer\", [], 0) = 0\n"
	check := func(s string) bool { _, err := inspectTrace([]byte(s), "/installer", "vacancy", 1); return err == nil }
	var bounded capture
	bounded.Write(bytes.Repeat([]byte{'a'}, 10000))
	if !bounded.overflow || bounded.Len() > 4096 {
		t.Fatal("unbounded diagnostic")
	}
	if _, err := inspectTrace([]byte(start), "/installer", "host-missing", 1); err == nil {
		t.Fatal("missing probe accepted")
	}
	if check(start + "mkdirat(1, \"/tmp/perfeng-proof-44\", 0700) = 0\nsetsid() = -1 EPERM (INJECTED)\nunlinkat(1, \"/tmp/perfeng-proof-445\", 0) = 0\nunlinkat(1, \"/tmp/perfeng-proof-44\", AT_REMOVEDIR) = 0\n") {
		t.Fatal("unrelated directory accepted")
	}
	if check("") || !check(start+"+++ exited with 1 +++\n") {
		t.Fatal("invalid baseline")
	}
	for _, attempt := range []string{
		"socket(AF_INET, SOCK_STREAM, 0) = -1 EPERM",
		`openat(1, "/bin/kubectl", O_RDONLY) = -1 ENOENT`,
		`openat(1, "kubectl", O_RDONLY|O_PATH) = 4</bin/kubectl>`,
		"connect(3, {}, 0) = -1 EPERM",
		"write(8</session/receipt>, x, 1) = 1",
		"openat(1, \"transient\", O_WRONLY|O_CREAT) = 4",
		"rename(\"transient\", \"new\") = 0",
		"unlinkat(1, \"transient\", 0) = 0",
		"execve(\"/bin/kubectl\", [], 0) = 0",
		"newfstatat(1, \"/bin/kubectl\", 0, 0) = -1 ENOENT",
		"+++ killed by SIGKILL +++",
	} {
		if check(start + attempt + "\n+++ exited with 1 +++\n") {
			t.Fatalf("missed %s", attempt)
		}
	}
}
