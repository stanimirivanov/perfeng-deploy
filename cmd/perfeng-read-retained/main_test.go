package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstalledRead(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "perfeng-read-retained")
	args := []string{"build", "-trimpath", "-buildvcs=false", "-o", bin}
	cover := os.Getenv("PERFENG_COVERDIR")
	if cover != "" {
		cover = filepath.Join(cover, "admin")
		if err := os.Mkdir(cover, 0700); err != nil {
			t.Fatal(err)
		}
		args = append(args, "-cover", "-covermode=set", "-coverpkg=.")
	}
	if b, err := exec.Command("go", append(args, ".")...).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, b)
	}
	session := filepath.Join(dir, "snapshot")
	if err := os.CopyFS(session, os.DirFS("testdata")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(session, 0700); err != nil {
		t.Fatal(err)
	}
	paths, err := filepath.Glob(session + "/*")
	if err != nil || len(paths) != 5 {
		t.Fatal("missing records")
	}
	for _, path := range paths {
		if err := os.Chmod(path, 0600); err != nil {
			t.Fatal(err)
		}
	}
	invoke := func(selection string, valid bool) {
		t.Helper()
		cmd := exec.Command(bin, selection)
		cmd.Dir = session
		cmd.Env = []string{"HOME=" + dir}
		if cover != "" {
			cmd.Env = append(cmd.Env, "GOCOVERDIR="+cover)
		}
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if valid {
			if err != nil || string(out) != "{\"checked\":\"offline-pre-approval\",\"requestID\":\"sha256:557e28af276cdf7e6e7ad90d8563b393ff37b4c265438d3f9d81e7c960c93181\",\"roles\":4}\n" || stderr.Len() != 0 {
				t.Fatalf("%s %s %v", out, stderr.Bytes(), err)
			}
		} else if err == nil || len(out) != 0 || !strings.Contains(stderr.String(), "restore") {
			t.Fatalf("expected refusal: %q %s %v", out, stderr.Bytes(), err)
		}
	}
	check := func(valid bool) { t.Helper(); invoke(session, valid) }
	check(true)
	if err := os.Symlink(dir, session+"/link"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", ".", session + "/missing/..", session + "/link/.."} {
		invoke(bad, false)
		check(true)
	}
	if err := os.Remove(session + "/link"); err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		original, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		write := func(b []byte) {
			t.Helper()
			if err := os.WriteFile(path, b, 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		check(false)
		write(original)
		check(true)
		fault := func(b []byte) {
			t.Helper()
			if bytes.Equal(original, b) {
				t.Fatal("ineffective substitution")
			}
			write(b)
			check(false)
			write(original)
			check(true)
		}
		fault(append(bytes.Clone(original), ' '))
		if strings.HasSuffix(path, "-completion") {
			changed := bytes.Clone(original)
			changed[len(changed)-8] ^= 1
			fault(changed)
			continue
		}
		// Keep the entire object and digest identical at the candidate address.
		fault(bytes.Replace(original, []byte("qualification-a-retained/"), []byte("qualification-a/"), 1))
		for _, field := range []string{"Manifest", "Config", "Layer"} {
			changed := bytes.Clone(original)
			prefix := []byte(`"` + field + `":"`)
			i := bytes.Index(changed, prefix)
			if i < 0 {
				t.Fatal("missing", field)
			}
			changed[i+len(prefix)] = 'A'
			fault(changed)
		}
	}
	if run([]string{session, "override"}, &bytes.Buffer{}) || run([]string{dir + "/unknown"}, &bytes.Buffer{}) {
		t.Fatal("unexpected input")
	}
	if run([]string{session}, shortWriter{}) {
		t.Fatal("truncated output")
	}
}

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }
