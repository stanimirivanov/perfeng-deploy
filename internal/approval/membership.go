// Package approval holds Perfeng's Operations approval rules for retained releases.
package approval

import (
	"bytes"
	"crypto/sha1" // The retained Git object format uses SHA-1 object identifiers.
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
)

const recordLimit = 256 << 10

var (
	commitPattern     = regexp.MustCompile(`^[a-f0-9]{40}$`)
	projectPattern    = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)
	digestPattern     = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	invalidMembership = errors.New("invalid approval membership proof")
	missingMembership = errors.New("approval unavailable at policy commit")
)

// ReplayMembership verifies the six original Git objects and approval bytes at
// the policy-selected commit. The envelope's signature is verified separately.
// Objects must be decoded from the bounded retained proof record before use.
func ReplayMembership(commit, project, digest string, objects [][]byte, record []byte) error {
	if !commitPattern.MatchString(commit) || !projectPattern.MatchString(project) || !digestPattern.MatchString(digest) || len(objects) != 6 {
		return invalidMembership
	}
	if !matchesObject("commit", commit, objects[0]) {
		return invalidMembership
	}
	first, _, _ := bytes.Cut(objects[0], []byte("\n"))
	root, ok := bytes.CutPrefix(first, []byte("tree "))
	if !ok || !commitPattern.Match(root) || len(objects[0]) <= len(first) {
		return invalidMembership
	}
	oid := string(root)
	names := []string{"projects", project, "approvals", "sha256", digest[7:] + ".dsse.json"}
	for i, name := range names {
		tree := objects[i+1]
		if !matchesObject("tree", oid, tree) {
			return invalidMembership
		}
		mode := "40000"
		if i == len(names)-1 {
			mode = "100644"
		}
		child, err := treeChild(tree, name, mode)
		if err != nil {
			return err
		}
		oid = child
	}
	if !matchesObject("blob", oid, record) {
		return invalidMembership
	}
	return nil
}

func matchesObject(kind, expected string, raw []byte) bool {
	if len(raw) > recordLimit {
		return false
	}
	hash := sha1.New()
	fmt.Fprintf(hash, "%s %d\x00", kind, len(raw))
	hash.Write(raw)
	return hex.EncodeToString(hash.Sum(nil)) == expected
}

func treeChild(tree []byte, name, mode string) (string, error) {
	var selected string
	for len(tree) != 0 {
		header, rest, ok := bytes.Cut(tree, []byte{0})
		if !ok || len(header) == 0 || len(rest) < sha1.Size {
			return "", invalidMembership
		}
		entryMode, entryName, ok := bytes.Cut(header, []byte(" "))
		if !ok {
			return "", invalidMembership
		}
		if string(entryName) == name {
			if string(entryMode) != mode || selected != "" {
				return "", invalidMembership
			}
			selected = hex.EncodeToString(rest[:sha1.Size])
		}
		tree = rest[sha1.Size:]
	}
	if selected == "" {
		return "", missingMembership
	}
	return selected, nil
}
