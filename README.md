# Perfeng deployment

This repository owns the installable Perfeng distribution. Operators select a published release and an approved target. Deployment qualification covers first installation, recovery and upgrade using the same procedure shipped with the release.

The ownership decision is accepted. The first release and its installation procedure are planned. Existing installations continue under their approved owners through individual cutovers.

- [Deployment ownership and acceptance](docs/decisions/0001-deployment-ownership.md)
- [Delivery milestones, dependencies and next work](tasks/plan.md)
- [Shared Perfeng roadmap](https://github.com/stanimirivanov/perfeng-environment/blob/main/docs/roadmap/milestones.md)

## Publish a candidate handoff

The supported offline publication command takes a full commit in this repository. That commit selects the installer's root Application, the target Kubernetes version, and native preparation revision. Use a clean checkout of the selected Deploy commit with Python 3.12+, PyYAML 6.0.3, cryptography 50.0.2, jsonschema 4.26.0, Git, kubectl 1.35.0 and Helm 4.1.4. Stage ordinary or bare Git clones of the public perfeng-environment and perfeng-k8s repositories in a common directory, retaining their HTTPS GitHub origins and all selected commits. CI stages these inputs before validation.

```sh
python -m handoff --release "$DEPLOY_SHA" --sources "$SOURCE_DIR" --output "$NEW_DIRECTORY"
```

Give the operator the resulting directory. Use its exact `root.json` for the separately approved enrollment review and its `handoff.json` for the private handoff. The handoff identifies the Deploy revision, root digest, source applications, destinations and consumer requirements in delivery order. The stage is the deadline before starting that stage. Match the root digest and target settings to the release before approving enrollment. The command renders locally and does not apply the root, provision an input or authorize a sync.

Use `--previous "$PREVIOUS_DEPLOY_SHA"` with a trusted prior release compatible with the documented render tools. The command checks out that release and executes its own publisher to produce `changes.json`. Review transitions of ownership and deadlines, additions, changed keys and removals. Keep credentials needed by retained targets and releases until their owners approve retirement. Each publication uses a new output directory. Failure emits a diagnostic and leaves that destination unpublished.

### Selection and private delivery

Publication validates the complete named installer root against the pinned Environment renderer. Only its immutable graph revision may vary. Each selected Application must permit separate manual activation. The named candidate starts at the Environment root captured in `release/selection.json`. Follow its selected child sources recursively. The current activation order creates the root graph, syncs the selected foundations, publishes native preparation inputs, runs preparation, then activates remaining workloads. Runtime Jobs follow workload activation. Classifying an input as externally delivered assigns the release role and deadline. Target approval designates the actual writer. Procedures refer to approved private inputs. The operator validates explicit key names with the authorized provider, delivers through the approved target route, and stops for owner verification on uncertain or retained state. T2 qualifies the production credential mechanism. Release publication alone grants no live authority.

The render profile supports local Kustomizations, Helm charts and the named candidate's multi-source Applications. Check each release's target settings and tool versions when introducing new forms. Review unsupported forms before enabling them. The pinned Environment adapter reuses its native preparation renderer for all seven Jobs and their ConfigMap. The selected Control Plane package also embeds Job manifests in its mounted runtime registry. These are resolved in the execution namespace. Component-owned key contracts in `release/delivery.json` are tied to the consumer revision. See the [delivery decision](docs/decisions/0002-release-delivery-rules.md).

Run the unit and publication tests in a Git checkout with `PERFENG_SOURCES` pointing to the staged sources and the pinned render tools on PATH.

```sh
python -m unittest discover -s tests -v
```
