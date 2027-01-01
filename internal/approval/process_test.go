package approval_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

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
