package preflight

import (
	"context"
	"errors"
	"github.com/stanimirivanov/perfeng-deploy/internal/approval"
	"github.com/stanimirivanov/perfeng-deploy/internal/layout"
	"github.com/stanimirivanov/perfeng-deploy/internal/provenance"
	"github.com/stanimirivanov/perfeng-deploy/internal/release"
	"github.com/stanimirivanov/perfeng-deploy/internal/retained"
	"io"
	"os"
)

func Verify(ctx context.Context, session *os.Root, selection approval.Selection) (string, error) {
	return verify(ctx, session, selection, "anonymous", "")
}

// VerifyAcquisition applies the additional bootstrap rules to new selections only.
func VerifyAcquisition(ctx context.Context, session *os.Root, selection approval.Selection, dir, revision string) (string, error) {
	if revision == "" {
		return "", errors.New("missing selected revision")
	}
	return verify(ctx, session, selection, dir, revision)
}

func verify(ctx context.Context, session *os.Root, selection approval.Selection, dirName, revision string) (string, error) {
	if selection.Project != "perfeng" {
		return "", errors.New("wrong Operations project")
	}
	dir := session
	for _, part := range []string{dirName, "layout"} {
		info, err := dir.Lstat(part)
		if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
			return "", errors.New("unsafe retained layout")
		}
		dir, err = dir.OpenRoot(part)
		if err != nil {
			return "", errors.New("missing retained layout")
		}
		defer dir.Close()
		pinned, err := dir.Stat(".")
		if err != nil || !os.SameFile(info, pinned) {
			return "", errors.New("changed layout directory")
		}
	}
	graph, err := layout.VerifyGraph(ctx, dir, selection, retained.Decode)
	if err != nil {
		return "", err
	}
	defer graph.Close()
	read := func(d string) ([]byte, error) {
		f, err := graph.Members.Open(d)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return io.ReadAll(f)
	}
	if revision != "" {
		for _, id := range []string{graph.Workload, graph.Enrollment} {
			raw, e := read(id)
			if e != nil {
				return "", e
			}
			doc, e := retained.Decode(raw)
			if e != nil {
				return "", e
			}
			if _, e = layout.ParseAcquiredArgo(doc); e != nil {
				return "", e
			}
		}
	}
	config, err := read(graph.ReleaseManifest.Config.Digest)
	if err != nil {
		return "", err
	}
	obj, err := retained.Decode(config)
	if err != nil {
		return "", err
	}
	var layers [3]map[string][]byte
	for i, m := range []layout.Manifest{graph.ReleaseManifest, graph.WorkloadManifest, graph.EnrollmentManifest} {
		f, err := graph.Members.Open(m.Layer.Digest)
		if err != nil {
			return "", err
		}
		layers[i], err = release.Layer(f)
		f.Close()
		if err != nil {
			return "", err
		}
	}
	index, err := release.Inspect(layers[0], layers[1], layers[2], obj["targetCapabilities"], graph.Workload, graph.Enrollment)
	if err != nil {
		return "", err
	}
	descriptor, err := read(graph.Descriptor)
	if err != nil {
		return "", err
	}
	proof, err := read(graph.ProofManifest.Layer.Digest)
	if err != nil {
		return "", err
	}
	if err := provenance.Verify(ctx, session, selection, index, descriptor, proof); err != nil {
		return "", err
	}
	if revision != "" {
		if index["deployRevision"] != revision {
			return "", errors.New("source revision mismatch")
		}
		if err := release.CheckPreparation(layers[0]); err != nil {
			return "", err
		}
	}
	return graph.Descriptor, nil
}
