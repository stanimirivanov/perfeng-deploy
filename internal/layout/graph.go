package layout

import (
	"context"
	"errors"
	"io"
	"os"

	"github.com/stanimirivanov/perfeng-deploy/internal/approval"
	"github.com/stanimirivanov/perfeng-deploy/internal/retained"
)

const releasePackage = "ghcr.io/stanimirivanov/perfeng-deploy/releases"
const argoPackage = "ghcr.io/stanimirivanov/perfeng-deploy/argo"

// PhysicalGraph holds the verified OCI object bytes and exact manifest edges.
// Resource inventory, enrollment, handoff, SBOM and independent provenance are
// still distinct Perfeng owner checks. Closing the graph releases its snapshots.
type PhysicalGraph struct {
	Members                                                              *VerifiedMembers
	Descriptor, Workload, Enrollment, Proof                              string
	ReleaseManifest, WorkloadManifest, EnrollmentManifest, ProofManifest Manifest
}

func (graph *PhysicalGraph) Close() error { return graph.Members.Close() }

// VerifyGraph proves the retained OCI object graph selected by Operations. Only
// independently approved references and digests from verified parent objects
// can select bytes. A strict decoder from D2 is required at every JSON boundary.
func VerifyGraph(ctx context.Context, root *os.Root, selection approval.Selection, decode approval.DecodeObject) (*PhysicalGraph, error) {
	if decode == nil {
		return nil, errors.New("strict OCI decoder unavailable")
	}
	d, err := reference(selection.Descriptor, releasePackage)
	if err != nil {
		return nil, err
	}
	p, err := reference(selection.Bundle, releasePackage)
	if err != nil || d == p {
		return nil, errors.New("invalid retained proof selection")
	}
	graph := &PhysicalGraph{Descriptor: d, Proof: p}
	members := []Member{{Digest: d, MaxBytes: MetadataLimit}, {Digest: p, MaxBytes: MetadataLimit}}
	set, err := Verify(ctx, root, d, members)
	if err != nil {
		return nil, err
	}
	doc, dLength, err := readObject(set, d, decode)
	if err == nil {
		graph.ReleaseManifest, err = ParseManifest(doc, "release", nil)
	}
	if err == nil {
		var proofDoc map[string]any
		proofDoc, _, err = readObject(set, p, decode)
		if err == nil {
			graph.ProofManifest, err = ParseManifest(proofDoc, "proof", &Object{Digest: d, Size: dLength})
		}
	}
	set.Close()
	if err != nil {
		return nil, err
	}
	members, err = addMember(members, graph.ReleaseManifest.Config, MetadataLimit)
	if err != nil {
		return nil, err
	}
	members, err = addMember(members, graph.ProofManifest.Config, MetadataLimit)
	if err != nil {
		return nil, err
	}
	set, err = Verify(ctx, root, d, members)
	if err != nil {
		return nil, err
	}
	config, _, err := readObject(set, graph.ReleaseManifest.Config.Digest, decode)
	if err == nil {
		graph.Workload, graph.Enrollment, err = ParseChildren(config, argoPackage)
	}
	set.Close()
	if err != nil {
		return nil, err
	}
	members = append(members, Member{Digest: graph.Workload, MaxBytes: MetadataLimit}, Member{Digest: graph.Enrollment, MaxBytes: MetadataLimit})
	set, err = Verify(ctx, root, d, members)
	if err != nil {
		return nil, err
	}
	workload, wLength, err := readObject(set, graph.Workload, decode)
	if err == nil {
		graph.WorkloadManifest, err = ParseManifest(workload, "argo", nil)
	}
	var eLength int64
	if err == nil {
		var enrollment map[string]any
		enrollment, eLength, err = readObject(set, graph.Enrollment, decode)
		if err == nil {
			graph.EnrollmentManifest, err = ParseManifest(enrollment, "argo", nil)
		}
	}
	set.Close()
	if err != nil {
		return nil, err
	}
	for _, manifest := range []Manifest{graph.ReleaseManifest, graph.ProofManifest, graph.WorkloadManifest, graph.EnrollmentManifest} {
		members, err = addMember(members, manifest.Config, MetadataLimit)
		if err != nil {
			return nil, err
		}
		members, err = addMember(members, manifest.Layer, LayerLimit)
		if err != nil {
			return nil, err
		}
	}
	set, err = Verify(ctx, root, d, members)
	if err != nil {
		return nil, err
	}
	for _, manifest := range []Manifest{graph.ProofManifest, graph.WorkloadManifest, graph.EnrollmentManifest} {
		raw, err := readMember(set, manifest.Config.Digest)
		if err != nil || string(raw) != "{}" {
			set.Close()
			return nil, errors.New("invalid empty OCI config")
		}
	}
	layout, err := retained.Read(ctx, root, "oci-layout", MetadataLimit)
	if err == nil {
		var doc map[string]any
		doc, err = decode(layout)
		if err == nil && (len(doc) != 1 || doc["imageLayoutVersion"] != "1.0.0") {
			err = errors.New("invalid OCI layout")
		}
	}
	if err == nil {
		var raw []byte
		raw, err = retained.Read(ctx, root, "index.json", MetadataLimit)
		if err == nil {
			var doc map[string]any
			doc, err = decode(raw)
			if err == nil {
				err = CheckIndex(doc, []Object{{d, dLength}, {graph.Workload, wLength}, {graph.Enrollment, eLength}})
			}
		}
	}
	if err != nil {
		set.Close()
		return nil, err
	}
	graph.Members = set
	return graph, nil
}

func addMember(members []Member, obj Object, limit int64) ([]Member, error) {
	if obj.Size > limit || obj.Size < 0 {
		return nil, errors.New("OCI member exceeds size limit")
	}
	for i, member := range members {
		if member.Digest != obj.Digest {
			continue
		}
		if member.Size != nil && *member.Size != obj.Size {
			return nil, errors.New("conflicting OCI member size")
		}
		members[i].Size = &obj.Size
		members[i].MaxBytes = min(member.MaxBytes, limit)
		return members, nil
	}
	return append(members, Member{Digest: obj.Digest, Size: &obj.Size, MaxBytes: limit}), nil
}

func readObject(set *VerifiedMembers, digest string, decode approval.DecodeObject) (map[string]any, int64, error) {
	raw, err := readMember(set, digest)
	if err != nil {
		return nil, 0, err
	}
	doc, err := decode(raw)
	return doc, int64(len(raw)), err
}

func readMember(set *VerifiedMembers, digest string) ([]byte, error) {
	reader, err := set.Open(digest)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	return io.ReadAll(reader)
}
