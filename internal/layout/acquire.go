package layout

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"

	"github.com/stanimirivanov/deployment-primitives/oci"
	"github.com/stanimirivanov/perfeng-deploy/internal/approval"
	"github.com/stanimirivanov/perfeng-deploy/internal/retained"
)

// ReadSource reads bounded representations from one independently chosen
// distribution. Only verified digest references can select further objects.
type ReadSource func(context.Context, string, int64) ([]byte, error)

// Acquire stages only the selected closure. The caller must discard private
// staging on failure and check the resulting physical layout before commit.
func Acquire(ctx context.Context, s approval.Selection, read ReadSource, stage func(string, []byte) error) error {
	d, err := reference(s.Descriptor, releasePackage)
	if err != nil {
		return err
	}
	p, err := reference(s.Bundle, releasePackage)
	if err != nil || p == d {
		return oci.ErrGraph
	}
	remaining := int64(graphByteLimit)
	seen := map[string]bool{}
	ids := [4]string{d, p}
	var subject oci.Inventory
	for i := range ids {
		id := ids[i]
		path := "blobs/sha256/" + id[7:]
		raw, err := read(ctx, path, MetadataLimit)
		if err != nil {
			return err
		}
		if fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) != id {
			return oci.ErrGraph
		}
		obj, err := retained.Decode(raw)
		if err != nil {
			return err
		}
		root := oci.Descriptor{Digest: id, Size: int64(len(raw)), MediaType: oci.Manifest}
		policy := oci.Policy{Root: root, Members: 3, MemberBytes: LayerLimit, TotalBytes: graphByteLimit, Configs: []string{emptyType}, Layers: []string{layerType}}
		var m Manifest
		switch i {
		case 0:
			m, err = ParseManifest(obj, "release", nil)
			policy.Configs = []string{configType}
			if _, explicit := obj["artifactType"]; explicit {
				policy.ArtifactType = configType
			}
		case 1:
			m, err = ParseManifest(obj, "proof", &Object{Digest: d, Size: subject.Root().Size})
			policy.Subject = subject
			policy.ArtifactType = bundleType
			policy.Layers = []string{bundleType}
		default:
			m, err = ParseAcquiredArgo(obj)
			policy.ArtifactType = emptyType
		}
		if err != nil {
			return err
		}
		if m.Config.Size > MetadataLimit || m.Layer.Size > LayerLimit {
			return oci.ErrGraph
		}
		var config []byte
		var sourceErr error
		open := func(ctx context.Context, member oci.Descriptor) (io.ReadCloser, string, error) {
			data := raw
			name := "blobs/sha256/" + member.Digest[7:]
			if member != root {
				b, e := read(ctx, name, member.Size)
				if e != nil {
					sourceErr = e
					return nil, "", e
				}
				data = b
			}
			if i == 0 && member.Digest == m.Config.Digest {
				config = data
			}
			if !seen[name] {
				remaining -= int64(len(data))
				if remaining < 0 {
					return nil, "", oci.ErrGraph
				}
				if e := stage(name, data); e != nil {
					sourceErr = e
					return nil, "", e
				}
				seen[name] = true
			}
			return io.NopCloser(bytes.NewReader(data)), member.MediaType, nil
		}
		inv, err := oci.VerifyGraph(ctx, open, root, policy)
		if sourceErr != nil {
			return sourceErr
		}
		if err != nil {
			return err
		}
		if i == 0 {
			subject = inv
			doc, err := retained.Decode(config)
			if err != nil {
				return err
			}
			ids[2], ids[3], err = ParseChildren(doc, argoPackage)
			if err != nil {
				return err
			}
		}
	}
	for _, name := range []string{"descriptor.json", "oci-layout", "index.json"} {
		b, e := read(ctx, name, MetadataLimit)
		if e != nil {
			return e
		}
		if e = stage(name, b); e != nil {
			return e
		}
	}
	return ctx.Err()
}
