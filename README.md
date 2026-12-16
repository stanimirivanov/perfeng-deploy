# Perfeng deployment

This repository owns the installable Perfeng distribution. Operators select a published release and an approved target. Deployment qualification covers first installation, recovery and upgrade using the same procedure shipped with the release.

The ownership decision is accepted. The first release and its installation procedure are planned. Existing installations continue under their approved owners through individual cutovers.

- [Deployment mechanism review policy and inventory](docs/decisions/0004-standard-substrates.md)
- [Deployment ownership and acceptance](docs/decisions/0001-deployment-ownership.md)
- [Installed operator runbook](docs/installer-runbook.md)
- [Installer release procedure](docs/installer-procedure.md)
- [Delivery milestones, dependencies and next work](tasks/plan.md)
- [Shared Perfeng roadmap](https://github.com/stanimirivanov/perfeng-environment/blob/main/docs/roadmap/milestones.md)

## Build a digest-addressed OCI release candidate

Use `python -m handoff publish --format oci` with the selected Deploy commit, staged public source histories and a new output directory. Pass the printed OCI manifest digest and directory to the offline verifier. The workflow uses the same content graph for publication, acquisition and independent verification. Infrastructure enrolls the explicit project selected for this graph before root activation. [Offline OCI candidate procedure](docs/handoff-architecture.md#offline-oci-candidates)

## Publish and verify a retained candidate

The build takes an immutable Deploy source commit. The resulting **release identity** is the SHA-256 digest of the exact bytes of `descriptor.json`, printed on success. Use a clean checkout, Python 3.12+, PyYAML 6.0.3, cryptography 50.0.2, jsonschema 4.26.0, Git, kubectl 1.35.0, Helm 4.1.4 and the preparation Pod validator. Install the publisher and its locked dependencies with `uv sync --locked --no-dev --extra publisher`. Stage ordinary or bare Git clones of the public perfeng-environment and perfeng-k8s repositories in a common directory with matching HTTPS GitHub origins and all selected commits.

Build the offline validator with Go 1.27.3 and add its directory to `PATH`.

```sh
validator_bin=$(mktemp -d)
CGO_ENABLED=0 GOTOOLCHAIN=local GOWORK=off go -C tools/preparation-policy build -mod=readonly -trimpath -buildvcs=false -o "$validator_bin/check-preparation-pod" .
export PATH="$validator_bin:$PATH"
```

```sh
release=$(python -m handoff --release "$DEPLOY_SHA" --sources "$SOURCE_DIR" --output "$NEW_DIRECTORY")
python -m handoff verify "$NEW_DIRECTORY" "$release"
```

The descriptor binds the enrollment root, payload index, delivery policy and operator handoff. The index binds each plain JSON manifest by digest to its source, Application, owner, namespace and stage. Native preparation outputs belong to the installer. Runtime Job templates remain inside their mounted ConfigMap and are read there for inventory purposes. Child Application declarations and the root retain the reviewed source topology and manual activation gates. M2 must qualify digest-pinned enrollment before this bundle is used to activate a target.

The builder reads the staged files back to generate the handoff. The handoff records its payload digest. The descriptor is written last to avoid a self-reference. The verifier takes an independently supplied descriptor digest, checks the files and regenerates the operator handoff from the retained requirements. It prints the verified JSON and requires only the verifier package, Python and PyYAML, with no Git checkout, source clones, Helm, kubectl or cluster. CI verifies the directory and reports the descriptor digest. Upload of the complete plaintext directory is restricted to private repositories. Authenticated OCI distribution and signer verification are M1 work.

Use reviewed public release sources. Keep credentials and owner evidence outside the release. Publication refuses Secret data and last-applied snapshots. Source review remains necessary for free-form scripts and configuration. Failed publication leaves the requested destination unpublished.

Compare two current-format retained releases using their trusted descriptor digests. Both releases must declare a runtime-template policy. Eligible rollback candidates use the same offline verification command. Perfeng Environment owns historical verification for superseded bundles.

```sh
python -m handoff compare "$OLD_DIRECTORY" "$OLD_DIGEST" "$NEW_DIRECTORY" "$NEW_DIGEST"
```

### Selection and private delivery

Deploy publishes the reviewed manual enrollment root. The selected `graphRevision` in `release/selection.json` pins the Environment graph at the reviewed repository and path. Publication follows the graph’s child sources recursively and checks their manual activation gates. The [installer procedure](docs/installer-procedure.md#root-activation-and-foundation-sync) requires separate approvals to create and sync the root. Observe the expected namespaces, workload project and child Applications before approving foundation sync. Preparation inputs and Jobs follow the foundations, then the remaining workloads activate. Runtime Jobs follow workload activation. Classifying an input as externally delivered assigns the release role and deadline. Target approval designates the actual writer. Procedures refer to approved private inputs. The operator validates explicit key names with the authorized provider, delivers through the approved target route, and stops for owner verification on uncertain or retained state. T2 qualifies the production credential mechanism. Release publication alone grants no live authority.

The render profile supports local Kustomizations, Helm charts and the named candidate's multi-source Applications. Check each release's target settings and tool versions when introducing new forms. Review unsupported forms before enabling them. Deploy reads the ordered ConfigMap and seven native Jobs from `release/preparation/` at the selected Deploy commit. The input pins fix the Git commit, path and SHA-256 for the public checkout shell and SQL bodies and Kubernetes Packaging image identities. The migration Job selects the published Control Plane image by digest and records the component source revision. Publication reads Environment inputs as data and evaluates all seven rendered Job templates against Kubernetes Restricted v1.35 and the preparation security context, including read-only root filesystems. The selected Control Plane package also embeds Job manifests in its mounted runtime registry. These are resolved in the execution namespace. Component-owned key contracts in `release/delivery.json` are tied to the consumer revision. See the [delivery decision](docs/decisions/0002-release-delivery-rules.md).

The [selection schema pilot](docs/selection-schema-pilot.md) records the offline compatibility and maintenance comparison behind retaining the current selection checks.

Run the unit and publication tests in a Git checkout with `PERFENG_SOURCES` pointing to the staged sources and the pinned render tools on PATH.

```sh
uv sync --locked
uv run --locked pytest --disable-socket -m "not integration"
uv run --locked pytest --cov --cov-branch
```

See the [Python module map and extension guide](docs/handoff-architecture.md) for the public interfaces, format ownership and quality checks.
