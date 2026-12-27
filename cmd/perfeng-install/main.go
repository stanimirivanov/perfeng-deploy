// perfeng-install is the staged Go installer candidate. The existing operator
// routes become available when their complete verification gates are ported.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime/debug"

	"github.com/stanimirivanov/perfeng-deploy/internal/cli"
	"github.com/stanimirivanov/perfeng-deploy/internal/preflight"
)

func main() { os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr)) }

func run(ctx context.Context, args []string, out, diagnostic io.Writer) int {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Fprintln(out, "Usage: perfeng-install preflight SESSION")
		fmt.Fprintln(out, "Go development candidate: retained-release validation is incomplete.")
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
	if route.Operation != "retained-release" {
		fmt.Fprintf(diagnostic, "perfeng-install %s refused [invalid-input]: Go candidate route unavailable. Deploy: await the implementation and review of this operation.\n", route.Operation)
		return 1
	}
	root, err := preflight.OpenSession(route.Session)
	if err != nil {
		fmt.Fprintf(diagnostic, "perfeng-install retained-release refused [checkout-host]: %s. Restore the stated host prerequisite and repeat preflight in a fresh shell. Operations: resolve before proceeding.\n", err)
		return 1
	}
	defer root.Close()
	if _, err := preflight.ReadRecords(ctx, root); err != nil {
		fmt.Fprintf(diagnostic, "perfeng-install retained-release refused [input-output]: %s. Verify source readability, the output path and transport availability. Operations: resolve before proceeding.\n", err)
		return 1
	}
	// The retained trust, graph and independent proof must pass together under
	// the reviewed D1/D2 dependency before invoking host.CheckHost. No operator
	// report or dependent probe is permitted in this candidate state.
	fmt.Fprintln(diagnostic, "perfeng-install retained-release refused [invalid-input]: Go release verification incomplete. Deploy: await reviewed approval, layout and provenance integration.")
	return 1
}
