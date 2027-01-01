package preflight

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"

	"github.com/stanimirivanov/deployment-primitives/inputset"
)

const kubectlDigest = "a2e984a18a0c063279d692533031c1eff93a262afcc0afdc517375432d060989"
const kubectlLimit = 128 << 20

// CheckHost checks the prerequisite of plain retained-release preflight. It
// never runs kubectl. Call this only after every release and trust check passes.
func CheckHost(ctx context.Context) error {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		return errors.New("Infrastructure: use the Linux amd64 checkout host")
	}
	message := errors.New("Infrastructure: stage kubectl v1.35.0 from the approved toolchain")
	path, err := exec.LookPath("kubectl")
	if err != nil || !filepath.IsAbs(path) {
		return message
	}
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		return message
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return message
	}
	defer root.Close()
	var digest [sha256.Size]byte
	if _, err := hex.Decode(digest[:], []byte(kubectlDigest)); err != nil {
		return message
	}
	set, err := inputset.Verify(ctx, root, []inputset.Entry{{Name: filepath.Base(path), SHA256: digest, MaxBytes: kubectlLimit}}, inputset.Limits{Members: 1, Bytes: kubectlLimit})
	if err != nil {
		return message
	}
	return set.Close()
}
