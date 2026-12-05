# Perfeng deployment

This repository owns the installable Perfeng distribution. Operators select a published release and an approved target. Deployment qualification covers first installation, recovery and upgrade using the same procedure shipped with the release.

The ownership decision is accepted. The first release and its installation procedure are planned. Existing installations continue under their approved owners through individual cutovers.

- [Installer runbook](docs/installer-runbook.md)
- [Deployment ownership and acceptance](docs/decisions/0001-deployment-ownership.md)
- [Delivery milestones, dependencies and next work](tasks/plan.md)
- [Shared Perfeng roadmap](https://github.com/stanimirivanov/perfeng-environment/blob/main/docs/roadmap/milestones.md)

## Publish and verify a retained candidate

The build takes an immutable Deploy source commit. The resulting **release identity** is the SHA-256 digest of the exact bytes of `descriptor.json`, printed on success. Use a clean checkout, Python 3.12+, PyYAML 6.0.3, cryptography 50.0.2, jsonschema 4.26.0, Git, kubectl 1.35.0 and Helm 4.1.4. Stage ordinary or bare Git clones of the public perfeng-environment and perfeng-k8s repositories in a common directory with matching HTTPS GitHub origins and all selected commits.

```sh
release=$(python -m handoff --release "$DEPLOY_SHA" --sources "$SOURCE_DIR" --output "$NEW_DIRECTORY")
python -m handoff verify "$NEW_DIRECTORY" "$release"
```

The descriptor binds the enrollment root, payload index, delivery policy and operator handoff. The index binds each plain JSON manifest by digest to its source, Application, owner, namespace and stage. Native preparation outputs belong to the installer. Runtime Job templates remain inside their mounted ConfigMap and are read there for inventory purposes. Child Application declarations and the root retain the reviewed source topology and manual activation gates. M2 must qualify digest-pinned enrollment before this bundle is used to activate a target.

The builder reads the staged files back to generate the handoff. The handoff records its payload digest. The descriptor is written last to avoid a self-reference. The verifier takes an independently supplied descriptor digest, checks the files and regenerates the operator handoff from the retained requirements. It prints the verified JSON and requires only the verifier package, Python and PyYAML, with no Git checkout, source clones, Helm, kubectl or cluster. CI archives the complete directory and reports the descriptor digest. Authenticated OCI distribution and signer verification are M1 work.

Use reviewed public release sources. Keep credentials and owner evidence outside the release. Publication refuses Secret data and last-applied snapshots. Source review remains necessary for free-form scripts and configuration. Failed publication leaves the requested destination unpublished.

Compare two retained releases using their trusted descriptor digests. The command prints responsibility changes and executes no historical publisher.

```sh
python -m handoff compare "$OLD_DIRECTORY" "$OLD_DIGEST" "$NEW_DIRECTORY" "$NEW_DIGEST"
```

### Selection and private delivery

Publication validates the complete named installer root against the pinned Environment renderer. Only its immutable graph revision may vary. Each selected Application must permit separate manual activation. The named candidate starts at the Environment root captured in `release/selection.json`. Follow its selected child sources recursively. The current activation order creates the root graph, syncs the selected foundations, publishes native preparation inputs, runs preparation, then activates remaining workloads. Runtime Jobs follow workload activation. Classifying an input as externally delivered assigns the release role and deadline. Target approval designates the actual writer. Procedures refer to approved private inputs. The operator validates explicit key names with the authorized provider, delivers through the approved target route, and stops for owner verification on uncertain or retained state. T2 qualifies the production credential mechanism. Release publication alone grants no live authority.

The render profile supports local Kustomizations, Helm charts and the named candidate's multi-source Applications. Check each release's target settings and tool versions when introducing new forms. Review unsupported forms before enabling them. The pinned Environment adapter reuses its native preparation renderer for all seven Jobs and their ConfigMap. The selected Control Plane package also embeds Job manifests in its mounted runtime registry. These are resolved in the execution namespace. Component-owned key contracts in `release/delivery.json` are tied to the consumer revision. See the [delivery decision](docs/decisions/0002-release-delivery-rules.md).

Run the unit and publication tests in a Git checkout with `PERFENG_SOURCES` pointing to the staged sources and the pinned render tools on PATH.

```sh
python -m unittest discover -s tests -v
```

## Contributor guidance

Update the [installer runbook](docs/installer-runbook.md) in the same PR whenever a change affects an installer action, prerequisite, approval, expected result or recovery step. For other PRs, state “No installer impact” in the review description. Mark each procedure planned until an authorized operator exercises it. When marking it rehearsed, link the sanitized evidence and identify the release descriptor digest. Use the generated handoff for release-specific inputs.
