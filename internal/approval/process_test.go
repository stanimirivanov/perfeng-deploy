package approval_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Drain both pipes after the limit. Wrapping the buffer avoids exposing
// bytes.Buffer.ReadFrom, which would bypass Write through io.Copy.
type capture struct {
	buf      bytes.Buffer
	overflow bool
}

func (c *capture) Write(p []byte) (int, error) {
	n := min(len(p), 4096-c.buf.Len())
	c.overflow = c.overflow || n < len(p)
	c.buf.Write(p[:n])
	return len(p), nil
}
func (c *capture) Bytes() []byte  { return c.buf.Bytes() }
func (c *capture) Len() int       { return c.buf.Len() }
func (c *capture) String() string { return c.buf.String() }
func (c *capture) Next(n int)     { c.buf.Next(n) }

// Only the isolated coverage run uses instrumented executables. Require an
// individual profile for every invocation, even an expected early exit.
func installedEnv(t *testing.T, cmd *exec.Cmd) {
	cmd.Env = []string{"PATH=" + cmd.Dir}
	if dir := os.Getenv("PERFENG_COVERDIR"); dir != "" {
		if os.Getenv("PERFENG_JOURNEY") != "" {
			t.Fatal("instrumented installer cannot issue evidence")
		}
		child, err := os.MkdirTemp(dir, "child-")
		must(t, err)
		cmd.Env = append(cmd.Env, "GOCOVERDIR="+child)
		t.Cleanup(func() {
			for _, prefix := range []string{"covmeta.", "covcounters."} {
				files, err := filepath.Glob(child + "/" + prefix + "*")
				if err != nil || len(files) != 1 {
					t.Error("missing or duplicate child profile", prefix)
				}
			}
		})
	}
}
