// Command perfeng-read-retained verifies one recovered Operations recording.
// It has no transport, approval or installation path.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/stanimirivanov/perfeng-deploy/internal/layout"
	"github.com/stanimirivanov/perfeng-deploy/internal/preflight"
	"github.com/stanimirivanov/perfeng-deploy/internal/retained"
)

const (
	candidate = "ghcr.io/stanimirivanov/registry-qualification-a"
	private   = candidate + "-retained"
	requestID = "sha256:557e28af276cdf7e6e7ad90d8563b393ff37b4c265438d3f9d81e7c960c93181"
	// Pin the entire recovered envelope including its signature and history.
	// Operations' public test signing seed cannot confer trust.
	completionDigest = "sha256:a75a555c7154cfdc42b41a0dfaa92c5ff736c7dc06cc20f0891228bb29b2634f"
	policy           = "sha256:12c3b7af6981516b4703a5302c0e05d7e095ab65b236c83a0223631f75e1c1c7"
)

type mapping struct {
	Role     string `json:"role"`
	Source   string `json:"source"`
	Retained string `json:"retained"`
}
type response struct {
	Request, Policy string
	Mapping         mapping
	Object          struct{ Manifest, Config, Layer []byte }
}

func digest(b []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(b)) }

func check(ctx context.Context, root *os.Root) bool {
	raw, err := retained.Read(ctx, root, requestID+"-completion", 100<<10)
	if err != nil || digest(raw) != completionDigest {
		return false
	}
	var envelope struct{ Payload []byte }
	var result struct {
		RequestID string
		Request   struct {
			Selection struct{ Descriptor, Proof, Workload, Enrollment, Inventory string }
		}
		Completion struct {
			Mappings []mapping
			Readback struct{ Evidence string }
		}
	}
	if json.Unmarshal(raw, &envelope) != nil || json.Unmarshal(envelope.Payload, &result) != nil || result.RequestID != requestID || len(result.Completion.Mappings) != 4 {
		return false
	}
	s := result.Request.Selection
	roots := [4]string{s.Descriptor, s.Proof, s.Workload, s.Enrollment}
	roles := [4]string{"installer", "provenance", "workload", "enrollment"}
	var inventory [4][3]string
	var subject *layout.Object
	for i, role := range roles {
		pkg := "/releases"
		if i >= 2 {
			pkg = "/argo"
		}
		suffix := pkg + "@" + roots[i]
		want := mapping{role, candidate + suffix, private + suffix}
		if result.Completion.Mappings[i] != want {
			return false
		}
		raw, err := retained.Read(ctx, root, s.Descriptor+"-"+role, 64<<10)
		var r response
		if err != nil || json.Unmarshal(raw, &r) != nil || r.Request != requestID || r.Policy != policy || r.Mapping != want {
			return false
		}
		canonical, _ := json.Marshal(r)
		if !bytes.Equal(raw, canonical) {
			return false
		}
		o := r.Object
		inventory[i] = [3]string{digest(o.Manifest), digest(o.Config), digest(o.Layer)}
		if inventory[i][0] != roots[i] {
			return false
		}
		doc, err := retained.Decode(o.Manifest)
		if err != nil {
			return false
		}
		kind := "argo"
		switch role {
		case "installer":
			kind = "release"
			config, err := retained.Decode(o.Config)
			if err != nil {
				return false
			}
			w, e, err := layout.ParseChildren(config, private+"/argo")
			if err != nil || w != s.Workload || e != s.Enrollment {
				return false
			}
		case "provenance":
			kind = "proof"
		}
		m, err := layout.ParseManifest(doc, kind, subject)
		if err != nil || m.Config != (layout.Object{Digest: inventory[i][1], Size: int64(len(o.Config))}) || m.Layer != (layout.Object{Digest: inventory[i][2], Size: int64(len(o.Layer))}) {
			return false
		}
		subject = nil
		if role == "installer" {
			subject = &layout.Object{Digest: s.Descriptor, Size: int64(len(o.Manifest))}
		}
	}
	rows, _ := json.Marshal(inventory)
	return digest(rows) == s.Inventory && s.Inventory == result.Completion.Readback.Evidence
}

func run(args []string, out io.Writer) bool {
	// OpenSession cleans paths. Reject ambiguous selections before normalization.
	if len(args) != 1 || !filepath.IsAbs(args[0]) || filepath.Clean(args[0]) != args[0] || args[0] == "/" {
		return false
	}
	root, err := preflight.OpenSession(args[0])
	if err != nil {
		return false
	}
	defer root.Close()
	if !check(context.Background(), root) {
		return false
	}
	const receipt = `{"checked":"offline-pre-approval","requestID":"` + requestID + `","roles":4}` + "\n"
	n, err := io.WriteString(out, receipt)
	return err == nil && n == len(receipt)
}

func main() {
	signal.Ignore(syscall.SIGPIPE)
	if !run(os.Args[1:], os.Stdout) {
		fmt.Fprintln(os.Stderr, "perfeng-read-retained SESSION refused. Discard partial output and restore the complete Operations recording and writable stdout.")
		os.Exit(1)
	}
}
