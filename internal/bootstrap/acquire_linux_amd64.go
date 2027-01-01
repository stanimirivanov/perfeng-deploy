// Package bootstrap owns the offline, local acquisition transaction.
package bootstrap

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"

	"github.com/stanimirivanov/deployment-primitives/bounded"
	"github.com/stanimirivanov/deployment-primitives/durable"
	"github.com/stanimirivanov/deployment-primitives/lock"
	"github.com/stanimirivanov/perfeng-deploy/internal/approval"
	"github.com/stanimirivanov/perfeng-deploy/internal/layout"
	"github.com/stanimirivanov/perfeng-deploy/internal/preflight"
	"github.com/stanimirivanov/perfeng-deploy/internal/retained"
)

const stage = ".acquiring"

var (
	ErrAuthority = errors.New("approval refused")
	ErrBinding   = errors.New("distribution binding failed")
	ErrState     = errors.New("conflicting or incomplete private acquisition")
	ErrIO        = errors.New("local acquisition failed")
)

type inputs struct {
	records   approval.RetainedRecords
	selection approval.Selection
	pins      []byte
	revision  string
}

func digest(b []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(b)) }

// selection.json is issued separately by Deploy, outside distribution/.
// Execution already requires independent authentication of the installer.
func readInputs(ctx context.Context, h *lock.Handle, root *os.Root, request string) (inputs, error) {
	var in inputs
	for _, item := range []struct {
		name string
		size int64
		out  *[]byte
	}{
		{"enrollment/enrollment.json", 256 << 10, &in.records.Enrollment},
		{"enrollment/policy.dsse.json", 256 << 10, &in.records.Policy},
		{"distribution/approval.dsse.json", 256 << 10, &in.records.Approval},
		{"distribution/approval-membership.json", 3 << 20, &in.records.Membership},
	} {
		b, e := retained.Read(ctx, root, item.name, item.size)
		if e != nil {
			return inputs{}, ErrIO
		}
		*item.out = b
	}
	var err error
	in.pins, err = durable.Read(h, "selection.json", 16384)
	if err != nil {
		return inputs{}, ErrBinding
	}
	pins, err := retained.Decode(in.pins)
	if err != nil {
		return inputs{}, err
	}
	if len(pins) != 10 || pins["platform"] != "linux/amd64" || pins["source"] != "distribution" {
		return inputs{}, ErrBinding
	}
	in.revision, _ = pins["revision"].(string)
	book, err := retained.Read(ctx, root, "distribution/book.md", 4<<20)
	if err != nil || len(book) == 0 || pins["book"] != digest(book) || pins["bookBytes"] != json.Number(fmt.Sprint(len(book))) {
		return inputs{}, ErrBinding
	}
	exe, err := os.Open("/proc/self/exe")
	if err != nil {
		return inputs{}, ErrIO
	}
	defer exe.Close()
	sum := sha256.New()
	n, err := bounded.Copy(ctx, sum, exe, 256<<20)
	if err != nil || pins["installer"] != fmt.Sprintf("sha256:%x", sum.Sum(nil)) || pins["installerBytes"] != json.Number(fmt.Sprint(n)) {
		return inputs{}, ErrBinding
	}
	s, err := approval.ResolveRequested(time.Now(), request, in.records, retained.Decode)
	if err != nil {
		return inputs{}, errors.Join(ErrAuthority, err)
	}
	if s.Project != "perfeng" || pins["descriptor"] != s.Descriptor || pins["bundle"] != s.Bundle || pins["builder"] != s.Signer {
		return inputs{}, ErrBinding
	}
	in.selection = s
	return in, nil
}

func (in inputs) unchanged(other inputs) bool {
	a, b := in.records, other.records
	return in.selection == other.selection && bytes.Equal(in.pins, other.pins) && bytes.Equal(a.Approval, b.Approval) && bytes.Equal(a.Membership, b.Membership) && bytes.Equal(a.Policy, b.Policy) && bytes.Equal(a.Enrollment, b.Enrollment)
}

func (in inputs) recordsToWrite() map[string][]byte {
	return map[string][]byte{"selection.json": in.pins, "approval.dsse.json": in.records.Approval, "approval-membership.json": in.records.Membership, "receipt.json": in.selection.ReceiptBytes()}
}

func syncDir(root *os.Root, name string) error {
	dir, err := root.Open(name)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

func write(root *os.Root, name string, data []byte) error {
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return ErrIO
	}
	n, err := f.Write(data)
	if errors.Join(err, f.Sync(), f.Close()) != nil || n != len(data) {
		return ErrIO
	}
	return nil
}

func source(root *os.Root, base string) layout.ReadSource {
	return func(ctx context.Context, name string, limit int64) ([]byte, error) {
		b, err := retained.Read(ctx, root, base+"/layout/"+name, limit)
		if err != nil {
			return nil, errors.Join(ErrIO, err)
		}
		return b, nil
	}
}

func populate(ctx context.Context, session, dir *os.Root, in inputs) error {
	for _, part := range []string{"layout", "layout/blobs", "layout/blobs/sha256"} {
		if dir.Mkdir(part, 0700) != nil {
			return ErrIO
		}
	}
	if err := layout.Acquire(ctx, in.selection, source(session, "distribution"), func(name string, b []byte) error { return write(dir, "layout/"+name, b) }); err != nil {
		return err
	}
	for name, b := range in.recordsToWrite() {
		if err := write(dir, name, b); err != nil {
			return err
		}
	}
	for _, part := range []string{"layout/blobs/sha256", "layout/blobs", "layout", "."} {
		if syncDir(dir, part) != nil {
			return ErrIO
		}
	}
	return nil
}

// Check the selected file set and its identity across slow proof verification.
// Never adopt extra files or follow aliases in a pending or committed result.
type snapshot map[string]*syscall.Stat_t

func (s snapshot) check(root *os.Root, base string) error {
	for name, prior := range s {
		info, err := root.Lstat(base + "/" + name)
		if err != nil {
			return ErrState
		}
		stat := info.Sys().(*syscall.Stat_t)
		if stat.Uid != uint32(os.Geteuid()) || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || stat.Nlink != 1 {
			return ErrState
		}
		if prior != nil && (prior.Dev != stat.Dev || prior.Ino != stat.Ino || prior.Ctim != stat.Ctim || prior.Size != stat.Size) {
			return ErrState
		}
		s[name] = stat
	}
	for part, n := range map[string]int{"": 5, "/layout": 4, "/layout/blobs": 1, "/layout/blobs/sha256": len(s) - 7} {
		if _, e := privateDir(root, base+part); e != nil {
			return ErrState
		}
		dir, e := root.Open(base + part)
		if e != nil {
			return ErrState
		}
		entries, e := dir.ReadDir(n + 1)
		dir.Close()
		if e != nil && e != io.EOF || len(entries) != n {
			return ErrState
		}
	}
	return nil
}

// Linux amd64 renameat2(RENAME_NOREPLACE) anchored to the checked session.
// A competing destination, even an empty directory, must survive.
func commit(parent *os.File) error {
	from, _ := syscall.BytePtrFromString(stage)
	to, _ := syscall.BytePtrFromString("anonymous")
	const renameat2 = 316
	const noReplace = 1
	fd := parent.Fd()
	_, _, e := syscall.Syscall6(renameat2, fd, uintptr(unsafe.Pointer(from)), fd, uintptr(unsafe.Pointer(to)), noReplace, 0)
	if e != 0 {
		return ErrState
	}
	if parent.Sync() != nil {
		return durable.ErrUncertain
	}
	return nil
}

func privateDir(root *os.Root, name string) (os.FileInfo, error) {
	st, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() || st.Mode().Perm() != 0700 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, ErrState
	}
	return st, nil
}

// Acquire verifies before publication and again on readback. A retry never
// replaces a committed result or deletes an unidentified staging directory.
func Acquire(ctx context.Context, path, request string) error {
	path = filepath.Clean(path)
	root, err := preflight.OpenSession(path)
	if err != nil {
		return err
	}
	defer root.Close()
	original, err := root.Stat(".")
	if err != nil {
		return ErrState
	}
	wait, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	h, err := lock.Acquire(wait, lock.Scope{Directory: path})
	if err != nil {
		return ErrState
	}
	defer h.Close()
	sameSession := func() bool {
		st, e := os.Lstat(path)
		return e == nil && os.SameFile(original, st) && st.Mode().Perm() == 0700
	}
	if !sameSession() {
		return ErrState
	}
	in, err := readInputs(ctx, h, root, request)
	if err != nil {
		return err
	}
	final, err := privateDir(root, "anonymous")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return ErrState
	}
	if _, err := root.Lstat(stage); !errors.Is(err, os.ErrNotExist) {
		return ErrState
	}
	verify := func(name string, want os.FileInfo) error {
		files := snapshot{}
		// Replay the SDK graph contract even on recovery. Reading an existing
		// acquisition cannot silently admit a broader graph than staging it.
		if e := layout.Acquire(ctx, in.selection, source(root, name), func(path string, _ []byte) error {
			files["layout/"+path] = nil
			return nil
		}); e != nil {
			return e
		}
		for file, b := range in.recordsToWrite() {
			files[file] = nil
			got, e := retained.Read(ctx, root, name+"/"+file, int64(len(b)))
			if e != nil || !bytes.Equal(got, b) {
				return ErrState
			}
		}
		if e := files.check(root, name); e != nil {
			return e
		}
		if _, e := preflight.VerifyAcquisition(ctx, root, in.selection, name, in.revision); e != nil {
			return e
		}
		if e := files.check(root, name); e != nil {
			return e
		}
		current, e := readInputs(ctx, h, root, request)
		if e != nil {
			return e
		}
		st, e := privateDir(root, name)
		if e != nil || !os.SameFile(want, st) || !in.unchanged(current) || !sameSession() || ctx.Err() != nil {
			return ErrState
		}
		return nil
	}
	if final == nil {
		if root.Mkdir(stage, 0700) != nil {
			return ErrIO
		}
		dir, e := root.OpenRoot(stage)
		if e != nil {
			return ErrState
		}
		defer dir.Close()
		final, e = dir.Stat(".")
		if e != nil {
			return ErrState
		}
		if e = populate(ctx, root, dir, in); e != nil {
			return e
		}
		if e = verify(stage, final); e != nil {
			return e
		}
		parent, e := root.Open(".")
		if e != nil {
			return ErrIO
		}
		defer parent.Close()
		if e = commit(parent); e != nil {
			return e
		}
	}
	if e := verify("anonymous", final); e != nil {
		return e
	}
	if syncDir(root, ".") != nil {
		return durable.ErrUncertain
	}
	return nil
}
