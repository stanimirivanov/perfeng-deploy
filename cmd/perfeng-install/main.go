// perfeng-install is the staged Go installer candidate. The existing operator
// routes become available when their complete verification gates are ported.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/stanimirivanov/deployment-primitives/durable"
	"github.com/stanimirivanov/deployment-primitives/strictjson"
	"github.com/stanimirivanov/perfeng-deploy/internal/approval"
	"github.com/stanimirivanov/perfeng-deploy/internal/bootstrap"
	"github.com/stanimirivanov/perfeng-deploy/internal/provenance"
	"github.com/stanimirivanov/perfeng-deploy/internal/retained"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/stanimirivanov/perfeng-deploy/internal/cli"
	"github.com/stanimirivanov/perfeng-deploy/internal/preflight"
)

func main() { os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr)) }

func run(ctx context.Context, args []string, out, diagnostic io.Writer) int {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Fprintln(out, "Usage: perfeng-install preflight SESSION")
		fmt.Fprintln(out, "Offline only: perfeng-install acquire-approved SESSION DIGEST --anonymous")
		return 0
	}
	if len(args) == 1 && args[0] == "--version" {
		version := "(devel)"
		if info, ok := debug.ReadBuildInfo(); ok {
			version = info.Main.Version
		}
		fmt.Fprintln(out, version)
		return 0
	}
	// These legacy entry points are unconditionally held, even with full
	// operands. Never load a writer, inspect its inputs or infer approval.
	if len(args) > 0 && (args[0] == "migration" || args[0] == "policy-publication") {
		return unavailable(diagnostic, args[0])
	}
	route, err := cli.Parse(args)
	if err != nil {
		var refusal *cli.Refusal
		if errors.As(err, &refusal) && refusal.Code == "checkout-host" {
			fmt.Fprintf(diagnostic, "perfeng-install arguments refused [checkout-host]: %s. Restore the stated host prerequisite and repeat preflight in a fresh shell. Operations: resolve before proceeding.\n", err)
		} else {
			fmt.Fprintf(diagnostic, "perfeng-install arguments refused [invalid-input]: %s. Check required fields and argument formats. Operations: resolve before proceeding.\n", err)
		}
		return 1
	}
	if route.Operation == "acquire-approved" {
		return acquire(ctx, route, out, diagnostic)
	}
	if route.Operation != "retained-release" {
		return unavailable(diagnostic, route.Operation)
	}
	root, err := preflight.OpenSession(route.Session)
	if err != nil {
		fmt.Fprintf(diagnostic, "perfeng-install retained-release refused [checkout-host]: %s. Restore the stated host prerequisite and repeat preflight in a fresh shell. Operations: resolve before proceeding.\n", err)
		return 1
	}
	defer root.Close()
	records, err := preflight.ReadRecords(ctx, root)
	if err != nil {
		fmt.Fprintf(diagnostic, "perfeng-install retained-release refused [input-output]: %s. Verify source readability, the output path and transport availability. Operations: resolve before proceeding.\n", err)
		return 1
	}
	selection, err := approval.ResolveRetained(time.Now(), records, retained.Decode)
	if err != nil {
		return refuse(diagnostic, "invalid-input", err)
	}
	descriptor, err := preflight.Verify(ctx, root, selection)
	if err != nil {
		return refuse(diagnostic, "bundle-integrity", err)
	}
	// Offline proof verification takes time. Recheck the signed window and
	// bind the result to the same retained records before probing the host.
	current, err := preflight.ReadRecords(ctx, root)
	if err != nil {
		return refuse(diagnostic, "input-output", err)
	}
	if _, err := approval.ResolveRetained(time.Now(), current, retained.Decode); err != nil {
		return refuse(diagnostic, "invalid-input", err)
	}
	if !bytes.Equal(records.Enrollment, current.Enrollment) ||
		!bytes.Equal(records.Policy, current.Policy) ||
		!bytes.Equal(records.Approval, current.Approval) ||
		!bytes.Equal(records.Membership, current.Membership) ||
		!bytes.Equal(records.Receipt, current.Receipt) {
		return refuse(diagnostic, "registry-refused", errors.New("retained records changed during proof verification"))
	}
	if err := preflight.CheckHost(ctx); err != nil {
		fmt.Fprintf(diagnostic, "perfeng-install retained-release refused [checkout-host]: %s. Restore the stated host prerequisite and repeat preflight in a fresh shell.\n", err)
		return 1
	}
	return deliver(out, diagnostic, descriptor)
}

func deliver(out, diagnostic io.Writer, descriptor string) int {
	// This is the CLI's final step. Let a closed stdout pipe return EPIPE
	// so we can still report the refusal on stderr.
	signal.Ignore(syscall.SIGPIPE)
	result := fmt.Appendf(nil, `{"checked":"retained-release","descriptor":%q,"nextAction":"Check host vacancy","owner":"Infrastructure","result":"passed"}`+"\n", descriptor)
	if n, err := out.Write(result); err != nil || n != len(result) {
		fmt.Fprintln(diagnostic, "perfeng-install retained-release refused [input-output]: discard incomplete output, restore writable stdout and repeat preflight.")
		return 1
	}
	return 0
}

func category(code string, err error) string {
	switch {
	case errors.Is(err, approval.ErrReceipt), errors.Is(err, provenance.ErrRoot), errors.Is(err, provenance.ErrBinary):
		code = "registry-refused"
	case errors.Is(err, provenance.ErrVerification):
		code = "invalid-input"
	case errors.Is(err, approval.ErrPolicyFreshness):
		code = "policy-freshness"
	case errors.Is(err, strictjson.ErrDuplicateName):
		code = "duplicate-json-field"
	case errors.Is(err, strictjson.ErrSyntax):
		code = "invalid-json"
	case errors.Is(err, strictjson.ErrObject):
		code = "json-object-required"
	case errors.Is(err, strictjson.ErrNonFinite), errors.Is(err, strictjson.ErrNumberRejected):
		code = "non-finite-json-number"
	case errors.Is(err, bootstrap.ErrAuthority):
		code = "invalid-input"
	}
	return code
}

func refuse(w io.Writer, code string, err error) int {
	code = category(code, err)
	fmt.Fprintf(w, "perfeng-install retained-release refused [%s]: %s. Operations: restore the current signed policy and complete approved release before retry.\n", code, err)
	return 1
}

func unavailable(w io.Writer, operation string) int {
	fmt.Fprintf(w, "perfeng-install %s refused [invalid-input]: Go candidate route unavailable. Deploy: await the implementation and review of this operation.\n", operation)
	return 1
}

func acquire(ctx context.Context, route cli.Route, out, diagnostic io.Writer) int {
	if err := bootstrap.Acquire(ctx, route.Session, route.Selection); err != nil {
		code := category("bundle-integrity", err)
		switch {
		case errors.Is(err, preflight.ErrSession):
			code = "checkout-host"
		case errors.Is(err, bootstrap.ErrState), errors.Is(err, preflight.ErrAcquisition):
			code = "registry-refused"
		case errors.Is(err, bootstrap.ErrIO), errors.Is(err, durable.ErrUncertain):
			code = "input-output"
		}
		fmt.Fprintf(diagnostic, "perfeng-install acquire-approved refused [%s]: preserve the session and reconcile any staged or committed result with Deploy before retry.\n", code)
		return 1
	}
	signal.Ignore(syscall.SIGPIPE)
	result := fmt.Appendf(nil, `{"checked":"acquire-approved","descriptor":%q,"nextAction":"Run retained preflight","owner":"Deploy","result":"passed"}`+"\n", route.Selection)
	if n, err := out.Write(result); err != nil || n != len(result) {
		fmt.Fprintln(diagnostic, "perfeng-install acquire-approved refused [input-output]: discard incomplete output, restore stdout and recheck the committed acquisition.")
		return 1
	}
	return 0
}
