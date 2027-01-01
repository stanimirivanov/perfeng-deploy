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

	"github.com/stanimirivanov/perfeng-deploy/tests/witness"
)

func observedRun(t *testing.T, run *witness.Observation, cmd *exec.Cmd, operation, fault string, invoke func(*exec.Cmd) error) error {
	t.Helper()
	defer func() {
		if out, ok := cmd.Stdout.(*capture); (ok && out.overflow) || cmd.Stderr.(*capture).overflow {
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
	// Signal injection needs syscall stops, including on strace 6.8.
	if fault != "interrupt" && (operation == "preflight" || operation == "host-missing") {
		args = append(args, "--seccomp-bpf")
	}
	switch fault {
	case "setup":
		args = append(args, "-e", "inject=mkdirat:error=EACCES")
	case "launch":
		args = append(args, "-e", "inject=setsid:error=EPERM")
	case "interrupt":
		// The pinned verifier checks procfs before opening the proof.
		// Interrupt that syscall, after exec. Killing at the exec stop
		// races the tracer and cannot establish successful launch.
		args = append(args, "-e", "inject=statfs:signal=SIGKILL:when=1")
	}
	cmd.Path = tracer
	cmd.Args = append(append(args, "--"), cmd.Args...)
	err = invoke(cmd)
	if cmd.ProcessState == nil {
		t.Fatal("trace unavailable")
	}
	files, e := filepath.Glob(trace + ".*")
	must(t, e)
	var threads [][]byte
	var childExit string
	exit := cmd.ProcessState.ExitCode()
	remaining := int64(8 << 20)
	for _, name := range files {
		info, err := os.Lstat(name)
		must(t, err)
		if !info.Mode().IsRegular() || info.Size() > remaining {
			t.Fatal("trace budget exhausted")
		}
		thread := read(t, name)
		remaining -= int64(len(thread))
		if len(thread) == 0 || !bytes.HasSuffix(thread, []byte("+++\n")) {
			t.Fatal("incomplete trace")
		}
		threads = append(threads, thread)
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
			childExit = terminal
		}
	}
	var data []byte
	for _, thread := range threads {
		if !emptyThread(thread, exit, childExit) {
			data = append(data, thread...)
		}
	}
	call, e := inspectTrace(data, bin, operation, exit)
	if e != nil {
		t.Fatalf("%s observation %d: %s", operation, len(run.Calls)+1, e)
	}
	if operation == "full-device" || operation == "closed-pipe" {
		call.Diagnostic = cmd.Stderr.(*capture).String()
	}
	if fault == "interrupt" {
		if call.Proof != "interrupted" {
			t.Fatal("interruption not observed")
		}
		// The child's exit signal alone cannot establish where it stopped.
		for _, marker := range []string{`execve("/proc/self/fd/`, `statfs("/proc"`, `"/proc/self/exe"`} {
			if _, err := inspectTrace(bytes.ReplaceAll(data, []byte(marker), []byte("absent")), bin, operation, cmd.ProcessState.ExitCode()); err == nil {
				t.Fatal("incomplete interruption accepted")
			}
		}
	}
	run.Calls = append(run.Calls, call)
	return err
}

// A just-cloned runtime thread can exit before strace sees its first
// syscall. Only discard that exact marker and a matching termination.
// The verifier can exit successfully even when the installer refuses.
// Read all threads first so a child's file can sort after its siblings.
func emptyThread(thread []byte, exit int, childExit string) bool {
	terminal, ok := bytes.CutPrefix(thread, []byte("???( <unfinished ...>\n"))
	if !ok || len(terminal) == 0 {
		return false
	}
	return string(terminal) == fmt.Sprintf("+++ exited with %d +++\n", exit) || string(terminal) == childExit
}

// Trace every descendant, including denied attempts and transient writes.
// Only summarize the transcript. It can contain private paths and file data.
var (
	tmpName     = regexp.MustCompile(`/tmp/perfeng-proof-[0-9]+`)
	writable    = regexp.MustCompile(`O_(CREAT|TRUNC|WRONLY|RDWR|TMPFILE|APPEND)`)
	allowedFD   = regexp.MustCompile(`^write\([0-9]+<(pipe:\[[0-9]+\]|anon_inode:\[eventfd\]|/tmp/#[0-9]+)>`)
	syscallName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
)

func inspectTrace(data []byte, bin, operation string, exit int) (witness.Call, error) {
	c := witness.Call{Operation: operation, Exit: exit, Trace: hash(data), Proof: "none"}
	bad := func(reason string) (witness.Call, error) {
		return c, fmt.Errorf("unsafe or incomplete trace (%s)", reason)
	}
	var started, verifier, ok, rejected, setup, launch, interrupted, cleaned, lookup bool
	var verifierImage, procCheck bool
	var tmp string
	var reads [3]bool
	var wrote bool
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
			if strings.HasPrefix(line, "write(1<") {
				if wrote || !resultWrite(line, operation, exit) {
					return bad("unexpected or repeated result")
				}
				wrote = true
				c.Delivery = map[string]string{"preflight": "complete", "full-device": "ENOSPC", "closed-pipe": "EPIPE"}[operation]
				continue
			}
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
			if name == "readlinkat" && tmp != "" && strings.Contains(line, `"/proc/self/exe", "`+tmp+`/0 (deleted)"`) {
				verifierImage = true
			}
			if strings.Contains(line, `/kubectl"`) || strings.Contains(line, `"kubectl"`) {
				lookup = true
			}
		case "statfs":
			if strings.HasPrefix(line, `statfs("/proc"`) {
				procCheck = true
			}
		case "fstatfs", "chdir", "getcwd", "waitid", "wait4":
		default:
			if line == "+++ killed by SIGKILL +++" {
				interrupted = true
				continue
			}
			if !strings.HasPrefix(line, "+++ exited with ") {
				if strings.Contains(line, "(") && syscallName.MatchString(name) {
					return bad("unapproved syscall " + name)
				}
				if name == "???" {
					return bad("unattributed thread")
				}
				return bad("unknown trace record")
			}
		}
	}
	if !wrote && (exit == 0 || operation == "full-device" || operation == "closed-pipe") {
		return bad("missing result write")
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
		case interrupted && !ok && !rejected && procCheck && verifierImage:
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

func resultWrite(line, operation string, exit int) bool {
	const result = `{"checked":"retained-release","descriptor":"` + subject + `","nextAction":"Check host vacancy","owner":"Infrastructure","result":"passed"}` + "\n"
	fd, tail, found := strings.Cut(line, ">, ")
	args, ret, ok := strings.Cut(tail, ") = ")
	if !found || !ok || args != fmt.Sprintf("%q, %d", result, len(result)) {
		return false
	}
	pipe := strings.HasPrefix(fd, "write(1<pipe:[")
	switch operation {
	case "preflight":
		return pipe && exit == 0 && ret == strconv.Itoa(len(result))
	case "full-device":
		return fd == "write(1</dev/full" && exit == 1 && strings.HasPrefix(ret, "-1 ENOSPC ")
	case "closed-pipe":
		return pipe && exit == 1 && strings.HasPrefix(ret, "-1 EPIPE ")
	}
	return false
}

func TestResultTrace(t *testing.T) {
	const start = "execve(\"/installer\", [], 0) = 0\n"
	const result = `{"checked":"retained-release","descriptor":"` + subject + `","nextAction":"Check host vacancy","owner":"Infrastructure","result":"passed"}` + "\n"
	good := fmt.Sprintf("write(1<pipe:[3]>, %q, 195) = 195\n", result)
	if _, err := inspectTrace([]byte(start+good), "/installer", "preflight", 0); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{start, start + strings.Replace(good, "= 195", "= 194", 1), start + good + good, start + strings.Replace(good, "passed", "forged", 1)} {
		if _, err := inspectTrace([]byte(s), "/installer", "preflight", 0); err == nil {
			t.Error("accepted missing, partial or repeated result")
		}
	}
}

func TestEffectObserver(t *testing.T) {
	// The verifier can succeed before the installer refuses a policy change.
	const empty = "???( <unfinished ...>\n"
	const success = "+++ exited with 0 +++\n"
	const refused = "+++ exited with 1 +++\n"
	if !emptyThread([]byte(empty+refused), 1, "") || !emptyThread([]byte(empty+success), 1, success) {
		t.Error("lost the verifier's successful thread exit on installer refusal")
	}
	for _, unexpected := range []string{"", empty, empty + success, empty + refused + "socket(", empty + "socket(1)\n" + refused, empty + "+++ killed by SIGKILL +++\n"} {
		if emptyThread([]byte(unexpected), 1, "") {
			t.Error("unattributed thread accepted")
		}
	}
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
