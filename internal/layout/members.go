// Package layout checks locally retained OCI bytes under the approved selection.
package layout

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"

	"github.com/stanimirivanov/deployment-primitives/inputset"
)

const (
	MetadataLimit = 4 << 20
	LayerLimit    = 128 << 20
	// Four manifests, four configs and four layers, the selected descriptor copy,
	// and room for no additional selected graph members. A proof is one of the layers.
	graphMemberLimit = 13
	graphByteLimit   = 4*LayerLimit + 9*MetadataLimit
)

var digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Member describes an OCI object from an already authenticated parent. The root
// may have only a digest, but parent descriptors also bind the exact Size.
type Member struct {
	Digest   string
	Size     *int64
	MaxBytes int64
}

// VerifiedMembers exposes the immutable member bytes. This check is one layer
// of release verification and does not establish approval or graph completeness.
type VerifiedMembers struct{ set *inputset.VerifiedSet }

// Verify checks the selected descriptor copy and the supplied complete batch of
// expected members using the common input verifier. The selection must include
// the descriptor blob. Each invocation checks all of its source bytes anew.
func Verify(ctx context.Context, root *os.Root, descriptor string, members []Member) (*VerifiedMembers, error) {
	if len(members) == 0 || len(members) >= graphMemberLimit || !digestPattern.MatchString(descriptor) {
		return nil, errors.New("invalid retained OCI selection")
	}
	entries := make([]inputset.Entry, 0, len(members)+1)
	var selected bool
	for _, member := range members {
		if !digestPattern.MatchString(member.Digest) || member.MaxBytes <= 0 || member.MaxBytes > LayerLimit {
			return nil, errors.New("invalid OCI member declaration")
		}
		raw, err := hex.DecodeString(member.Digest[7:])
		if err != nil {
			return nil, errors.New("invalid OCI member digest")
		}
		entry := inputset.Entry{Name: "blobs/sha256/" + member.Digest[7:], SHA256: [32]byte(raw), Size: member.Size, MaxBytes: member.MaxBytes}
		entries = append(entries, entry)
		if member.Digest == descriptor {
			copyEntry := entry
			copyEntry.Name = "descriptor.json"
			copyEntry.MaxBytes = min(entry.MaxBytes, MetadataLimit)
			entries = append(entries, copyEntry)
			selected = true
		}
	}
	if !selected {
		return nil, errors.New("selected descriptor blob missing from OCI selection")
	}
	set, err := inputset.Verify(ctx, root, entries, inputset.Limits{Members: graphMemberLimit, Bytes: graphByteLimit})
	if err != nil {
		// The shared verifier, when indexed, identifies the selected member. Only
		// prevalidated digest-derived names can appear in the operator diagnostic.
		var failure *inputset.Error
		if errors.As(err, &failure) && failure.Index >= 0 && failure.Index < len(entries) {
			return nil, fmt.Errorf("retained OCI member %s failed verification", entries[failure.Index].Name)
		}
		return nil, errors.New("retained OCI selection failed verification")
	}
	return &VerifiedMembers{set: set}, nil
}

func (members *VerifiedMembers) Open(digest string) (io.ReadCloser, error) {
	if !digestPattern.MatchString(digest) {
		return nil, errors.New("invalid OCI member digest")
	}
	return members.set.Open("blobs/sha256/" + digest[7:])
}

func (members *VerifiedMembers) Close() error { return members.set.Close() }
