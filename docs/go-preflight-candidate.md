# Go retained-release preflight candidate

[#312](https://github.com/stanimirivanov/perfeng-deploy/issues/312) develops the Linux amd64 Go installer in a separate, local candidate. The existing operator and publication approvals remain held. The installer command must return the original success result only after all of the following pass in order.

1. Parse the retained-release route and open the operator's private session.
2. Recheck the independently enrolled Operations key, policy floor, freshness, revocations and signed approval against the exact policy-selected Git objects and retained receipt.
3. Verify the approved OCI descriptor and detached proof graph, including all selected member digests and descriptor lengths.
4. Reproduce the enrolled Application graph, complete indexed layer inventory, original handoff and SBOM. Compare the selected target capabilities and project. Compare the SLSA predicate, verify the independently enrolled trust root and Cosign pin, and verify signature and transparency inclusion offline against the verified bytes.
5. Check the Linux amd64 host's pinned kubectl and return the original `retained-release` result. Every earlier failure must stop before this host check.

## Local development status

The candidate recognizes the retained command grammar and opens bounded retained records using the D1 custody reader. Approval membership, signed policy validation, receipt matching, physical OCI graph and SLSA claims have separate synthetic positive and refusal cases. `layout.VerifyGraph` uses the common D1 verifier and retains read-only snapshots, checking all selected bytes again when the next call begins. These are development tests.

The D2 strict decoder and bounded process adapter still require reviewed interfaces. The candidate must complete all resource-level graph, archive, handoff and SBOM reproduction, independent Cosign proof, and original result and refusal integration before operator qualification. At present it stops with exit 1 and empty stdout even when the retained record files are available. No host checks are reached. The route has no target writes.

The current released layout may have been produced under a group-writable umask inside a private session. Before cutover, check real retained layouts and resolve D1's stricter directory custody requirement with Operations and the shared primitive owner. Preserve original bytes and record the approved custody procedure.

## Mechanism declaration and evidence

| Existing inventory ID | Local Go evidence | Remaining gate |
| --- | --- | --- |
| `operations-freshness` | `internal/approval` policy signature, freshness, revocation and membership tests | D2 strict decoding, real retained control, existing Operations disposition |
| `installer-distribution` | `internal/approval` Git replay and byte-exact receipt checks | Independent installer distribution acquisition and selection verification remain in P2 |
| `oci-proof-subject` | `internal/layout` D1 digests, exact manifest subject and index, changed and restored graph tests | Full archive and enrolled content check |
| `build-provenance` | `internal/provenance` selected subject, builder, materials and checkpoint presence | Pinned independent offline signature and inclusion verification |
| `checkout-preflight-vacancy`, `checkout-preflight-access`, `checkout-private-image-reader` | `internal/cli` recognizes their existing operand forms | Their real host and target behavior is outside the plain preflight route |
| `preparation-pod-restricted`, `preparation-pod-security-context` | Root module retains original Kubernetes v1.35.0 client and Pod Security Admission pins and exact checker source | Run existing independent render-policy matrix on its reviewed Go equivalent lane |

Before opening a PR, update the affected existing inventory rows and declaration against the complete code and evidence, and arrange the equivalent required `Deployment mechanism classification` check. Both the current mechanism review and release handoff PR workflows invoke superseded interpreter tooling. Keep their required guarantees and branch protection in place until the Go equivalents are ready.

## Build and verification

Use Go 1.27.3. The root module also owns the existing `tools/preparation-policy` command and preserves its dependency selections. The installer imports unreleased D interfaces. During concurrent development, use a temporary Go workspace with an isolated D candidate and keep its location outside the repository. Adoption requires a reviewed immutable D1+D2 version and checksums, verified with `GOWORK=off`, `GOTOOLCHAIN=local` and `GOPROXY=off` in a clean source snapshot. Run `go mod verify`, `go vet ./...`, `go test -count=1 ./...`, `go test -race -count=1 ./...` and `go build -trimpath ./cmd/...`. Exercise the installed program outside the source tree, including a real valid control and the paired #302 stopping-point and failure evidence. Until those checks pass, preserve the original release and the candidate's safe stop.
