package provenance

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"github.com/stanimirivanov/deployment-primitives/process"
	"github.com/stanimirivanov/perfeng-deploy/internal/approval"
	"github.com/stanimirivanov/perfeng-deploy/internal/retained"
	"os"
	"path/filepath"
	"time"
)

var ErrVerification = errors.New("offline provenance verification failed")
var ErrRoot = errors.New("restore policy-bound trusted root")
var ErrBinary = errors.New("restore the enrolled Cosign 3.0.2")

const cosignDigest = "sha256:46dbdcb5467a3dfec2526923d0b3365e40c8d9dc00ec23d5aca3437449e8cbfd"

// Verify checks the very same descriptor and proof snapshots as the graph.
// Cosign sees only immutable inputs and an empty, private HOME.
func Verify(ctx context.Context, root *os.Root, selected approval.Selection, index map[string]any, descriptor, bundle []byte) error {
	proof, err := retained.Decode(bundle)
	if err != nil {
		return err
	}
	if err := CheckClaims(proof, index, selected, retained.Decode); err != nil {
		return err
	}
	trust, err := retained.Read(ctx, root, "enrollment/trusted-root.json", 4<<20)
	if err != nil || fmt.Sprintf("sha256:%x", sha256.Sum256(trust)) != selected.TrustedRootDigest {
		return ErrRoot
	}
	binary, err := retained.Read(ctx, root, "enrollment/cosign-linux-amd64", 200<<20)
	if err != nil || fmt.Sprintf("sha256:%x", sha256.Sum256(binary)) != cosignDigest {
		return ErrBinary
	}
	failed := ErrVerification
	dir, err := os.MkdirTemp("/tmp", "perfeng-proof-")
	if err != nil {
		return failed
	}
	defer os.RemoveAll(dir)
	var pins []*os.File
	for i, data := range [][]byte{binary, trust, bundle, descriptor} {
		name := filepath.Join(dir, fmt.Sprint(i))
		mode := os.FileMode(0400)
		if i == 0 {
			mode = 0500
		}
		if os.WriteFile(name, data, mode) != nil {
			return failed
		}
		file, err := os.Open(name)
		if err != nil {
			return failed
		}
		defer file.Close()
		if os.Remove(name) != nil {
			return failed
		}
		pins = append(pins, file)
	}
	argv := []string{"cosign", "verify-blob-attestation", "--offline", "--type", "slsaprovenance1", "--new-bundle-format", "--trusted-root", "/proc/self/fd/3", "--bundle", "/proc/self/fd/4", "--certificate-identity", selected.Signer, "--certificate-oidc-issuer", selected.Issuer, "/proc/self/fd/5"}
	spec := process.Spec{Executable: pins[0], ExtraFiles: pins[1:], MaxStdout: 1 << 20, MaxStderr: 1 << 20, Timeout: 60 * time.Second, Cleanup: 2 * time.Second}
	if _, err := process.Run(ctx, spec.WithInvocation(argv, dir, []string{"HOME=" + dir}, nil)); err != nil {
		return failed
	}
	return nil
}
