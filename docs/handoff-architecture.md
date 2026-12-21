# Handoff module boundaries

The CLI exposes the same release identities as the library. Publication resolves an immutable Deploy Git selection, renders each Application, retains the rendered bytes, and then reproduces the inventory from the retained bundle before exposing the output directory. Acquisition reads the separate OCI V2 format and streams to encryption. [Deployment ownership](decisions/0001-deployment-ownership.md) and [release delivery rules](decisions/0002-release-delivery-rules.md) define the ownership and handoff requirements.

| Module | Decision it owns | Entry point |
| --- | --- | --- |
| `handoff` | When a fully verified publication becomes visible | `publish` |
| `handoff.cli` | Parse arguments and format safe command results | `main` |
| `handoff.errors` | Map typed refusals to stable recovery actions | `Refused`, `Code`, `catalog` |
| `handoff.models` | Share typed manifest and inventory records | `Record`, `Reference`, `Requirement`, `Inventory`, `ReleaseInputs` |
| `handoff.policy` | Inspect the selected policy against enrolled release inputs | `inspect_policy` |
| `handoff.rendering` | Manual Application traversal, duplicate precedence, source extraction and render semantics | `graph` with an injected renderer, or `render_release` |
| `handoff.inventory` | Whether a consumer needs external delivery by its first use | `build_inventory` and `compare_inventories` |
| `handoff.dispatch` | Seal an observed claim before a single bounded TLS POST | `send_claimed` |
| `handoff.runs` | Preserve a single principal-scoped Run attempt and its receipt | `installer`, checkout CI adapter |
| `handoff.storage` | Verify the SOPS executable pin, authenticate a versioned SOPS package and bind it to a reviewed server claim | `delivery`, `ServerInput`, `verify_sops` |
| `handoff.installer` | Retain vacancy and authenticated reader results, match Infrastructure plan and observer enrollment, retain independently observed foundation readiness and revalidate it before Job dispatch, recheck synced member identities for the foundation worklist, deliver approved Database Secrets, compare enrolled AppProject phases activate the approved root, reconcile disposable foundations and verify the two retained database Jobs against independent PostgreSQL logins before read-only migration review | `main`, `preflight`, `Target`, `Connection`, `Route` (parse-only dispatch metadata for the installer book), `migration.verify_preview` and `migration.verify_observation` (offline inventory and signed payload checks without attribution) |
| `handoff.release` | V1 member identity, manifest eligibility and offline reproduction | `retain`, `verify` and `compare` |
| `handoff.oci_release` | OCI layer membership, digest binding, SBOM and offline reproduction | `build_layout` and `verify_layout` |
| `handoff.trust` | Signed policy and digest-addressed Operations approval | `resolve_approval` |
| `handoff.distribution` | Verify exact installer files against an independently selected Git blob before setup | `acquire`, `selection`, `main` |
| `qualification.review.distribution` | Stage the tested files and dated register against the verified descriptor | `stage_installer` |
| `handoff.delivery` | Independent verification of encrypted acquisition and provenance | `verify_handoff` |
| `handoff.registry` | Package scope, pull-token lifetime and the delivery redirect | `Registry.fetch`, `Registry.verify_control_plane` (fresh private manifest check) |
| `handoff.acquire` | Object traversal, byte limits, digest verification and completion of the tar | `acquire` |
| `handoff.canonical_json` | Strict UTF-8 metadata parsing and deterministic encoding profiles | `parse_json` and `encode` |

The direct imports between implementation areas are checked against the installed package in CI.

```mermaid
flowchart TD
    acquire --> registry
    canonical_json --> errors
    cli --> acquire
    cli --> canonical_json
    cli --> delivery
    cli --> errors
    cli --> oci_release
    cli --> publish
    cli --> registry
    cli --> release
    cli --> trust
    delivery --> acquire
    delivery --> canonical_json
    delivery --> errors
    delivery --> oci_release
    delivery --> registry
    delivery --> trust
    dispatch --> canonical_json
    distribution --> canonical_json
    installer --> canonical_json
    installer --> delivery
    installer --> dispatch
    installer --> errors
    installer --> registry
    installer --> runs
    installer --> storage
    inventory --> errors
    inventory --> models
    oci_release --> canonical_json
    oci_release --> inventory
    oci_release --> models
    policy --> delivery
    publish --> errors
    publish --> oci_release
    publish --> release
    publish --> rendering
    registry --> canonical_json
    registry --> errors
    release --> canonical_json
    release --> inventory
    release --> models
    rendering --> canonical_json
    rendering --> errors
    rendering --> models
    runs --> canonical_json
    runs --> delivery
    runs --> errors
    storage --> canonical_json
    storage --> dispatch
    storage --> errors
    trust --> canonical_json
    trust --> errors
```

## Storage recovery qualification outside the installer

The E3 writer and independent observer share a private [SOPS reader](../src/handoff/storage.py).
Each authenticates the same ciphertext against independently enrolled trust
and decrypts with its own age identity. Neither role receives the other key.
The foundation adapter calls the installed stage verifier even on read-only
resume. The wheel supports enrolled disposable server creation, both foundation syncs and the retained database-roles and keycloak-database Jobs. Workload dispatch and handover remain excluded.


[ADR 0003](decisions/0003-installer-writer-and-recovery.md) separates the
root Application invariant from writes that can outlive a caller.
The checkout-only `qualification.e3.review_capture` operation reconstructs
the unsigned Database fragment for both producer review and signed replay.
Only the offline qualification model attempts transaction attribution.

The checkout-only `qualification.e3.recovery` facade exposes `Attempt`,
`Writer` and `RecordingAPI`. The caller is the [fault matrix](../tests/recovery/test_journal.py).
Run `uv run --locked --extra publisher pytest -q tests/recovery` from the checkout.
The wheel excludes the package. No installer command imports it.

```text
fresh writer directory -> file fsync -> no-replace link -> directory fsync
    -> immutable API bytes -> verified readback -> conditional intent head
    -> one synthetic send -> independent observation -> conditional outcome
fresh process -> same API and verified history -> observe or hold
```

Only the invocation that receives the winning intent acknowledgement can
send. A detached file or API record grants nothing. A pending attempt with
no attributable effect stops. The tests use separately generated Ed25519
owner and Operations keys. The recording API verifies the exact signed
decision against the original scope and head. A transfer requires withdrawal,
denial, complete audit, zero outstanding requests, a resolved attempt and a
new principal and authorization. Activation is separate. A frozen writer
cannot resume sending even if it paused immediately before dispatch.

The API models a single protected Lease, immutable records, a witness,
archive, audit and destination in memory. Its lock models server-side atomic
updates. It survives client loss only. The test processes use different
directories on one machine. Events schedule faults and carry no evidence.
The synthetic request contains no Secret material. Never hash a Secret
payload into these records. Real admission, independent durable custody,
restore, service-side fencing and the live revocation deadline remain
unqualified. All [seven storage operations](decisions/e3-first-write-mutation-set.md)
remain held. No existing writer is rerouted through this model.

## Wire contracts

The V1 payload index binds an ordered list of manifest paths and digests, the Application source revisions, owners, namespaces, target, stage order and Deploy revision. Each delivery row identifies an object by namespace, kind and name and assigns a role and procedure. Optional component contracts bind whole-object uses to exact keys at one component revision. Direct and projected Secret and ConfigMap volumes with omitted or empty `items` mount every key. Handoffs now include the revision-bound contract keys for explicit `items: []`. Nonempty mappings select only their listed keys. The derived handoff records the union of required keys, every consumer, the first-use deadline, and any earlier selected controller and its readiness condition. V1 JSON uses sorted keys, two-space indentation, literal UTF-8 and a final newline. The compact ASCII profile has a distinct name and never determines V1 identities.

Verification checks every member digest and reproduces the handoff. Comparison checks both supplied descriptor digests and their members and compares the two published inventories. The current V1 payload index requires an explicit runtime-template policy. Current-format rollback candidates follow the same digest and reproduction checks. An older handoff that recorded `wholeObject: false` for `items: []` can fail exact reproduction even when no component key contract applies. Hold that rollback and preserve the original retained bytes and digest. If a corrected candidate is eligible, publish it, obtain independent approval for its new descriptor digest, and run the usual digest and reproduction checks. A superseded payload index without that policy receives an unsupported-format diagnostic. Environment owns historical verification and resume.

The Deploy revision binds the reviewed manual enrollment composition and native preparation manifests. Environment supplies the pinned graph and public preparation input bodies. Kubernetes Packaging supplies the pinned execution-image identities and workload packaging. The migration Job pins the Control Plane image digest and records its component source revision. The installer members identify their Deploy composition revision, while Argo members retain their selected source revisions.

The target API profile lists the Argo, Cilium and Gateway APIs required by the pinned checkout alongside the selected Kubernetes version. Helm receives each value with `--api-versions`. The Gateway, HTTPRoute and BackendTLSPolicy versions come from the [selected Environment manifests](https://github.com/stanimirivanov/perfeng-environment/blob/cd4f3927e0a19895d8e1149321bf557e7d13c533/gitops/environments/checkout-439/sources/https/gateway.yaml). A new target requires review of discovery and comparison with Argo's manifests as part of qualification.

Deploy checks the offline Kustomize source profile recursively and applies the effective Application overrides before rendering. The delegation pilot records the behavior of pinned kubectl and the profile cases that still require Deploy's checks. [Kustomize source profile qualification](kustomize-profile-qualification.md).

## Extend and verify

The `perfeng-handoff` distribution installs both `handoff` and `qualification`.
The synthetic candidate command forwards the reviewed checkout fixture to
`qualification.run_candidate`. Library callers can use `qualification.build_candidate`
with an explicit fixture. The acquisition workflow invokes the installed
`python -I -B -m qualification probe` and `python -I -B -m qualification readback`
commands in separate jobs. Both use `qualification.run_acquisition`, which accepts
separate adapters for restricted GHCR requests and public Infrastructure Actions
metadata. The fixture, operator YAML, patch payloads and disposable lab are
checkout assets. Qualification uses the public `handoff` interface and the
importer checks that `handoff` is independent of qualification.
Maintained qualification logic belongs in Python under `src/qualification`;
keep E3 checkout assets in `qualification/e3/` declarative. The
`qualification.e3` subpackage runs from the checkout and receives the same
typing, lint, coverage and mutation settings. Package discovery excludes it
from the installer wheel while #19 is proposal-only. The declaration check
inspects the built wheel for that entire subpackage.

The checkout-only `qualification.e3 submit-run` command locks the session.
`_run_gate` binds the observer and Gateway trust to the disposable UID.
`_ci_run` uses the shared `handoff.runs` intent and the same `verify-stage` adapter
as guarded sync before a first Run POST or replay. The installed wheel excludes
the Gateway and writer pending Deploy review under #174. Installed reads bind
the receipt to the retained graph and compare the registered original locally.

Deploy maintains the checkout-only `python -m qualification.review` command.
Its public interface exposes `Inventory`, `review_report` and `main`.
The Git and Actions adapter compares the committed CSV at the merge base and
head. Inventory rules and report generation share those rows and a UTC date.
The installed proposal checks build the head wheel, reject bundled review
tooling and exercise the operator entry points. For each of the following
pending proposals the validator requires the registered selector and its
recorded observation in addition to command and package exclusions.

| Proposal | Reachable from the wheel | Limit of the recorded evidence |
| --- | --- | --- |
| checkout-ci-gateway | With a verified release, enrolled UID and Gateway, selected request and original principal-bound intent, both Run reads refuse uncertain acceptance. With the matching receipt, registered artifact and original they return the expected ID and measurements. | No installed CI exchange, POST or replay route. The public Attempt library accepts a caller-supplied sender. Its simulated lost reply and replay are fixture controls outside those reads. No Gateway verdict or CI authorization follows. |
| checkout-workload-sync-dispatch | Registered observer and scoped writer identities on an approved workload graph can check the namespace UID and exact SelfSubjectAccessReviews. The two separate foundation sync routes can patch only their named fixtures. | An access review can ask about PATCH. It does not patch an Application. Workload dispatch, retry and Console upgrade are absent. No full workload stage or upgrade verdict was exercised. |
| storage-writer-tenure | With approved enrollment, signed package, absent Secret and original mutable claim, the first delivery spends the claim and attempts one recorded Secret POST. On lost acknowledgement the same command rereads the immutable claim and refuses before another send. | No installed Lease transfer or recovery verdict. The spent claim proves neither effect nor drain. Independent reconciliation remains with Storage and Operations. |

The held calls must leave session files unchanged. Tests reject a missing
selector, a skip, an earlier refusal, an unexpected effect or a positive
verdict. Decisions remain under #174, #175, #18 and #19. Independent audit
remains under #73.

Tests call the maintained commands and exports in each package's `__all__` and
fake external tools or transports at their boundaries.

To add a manifest kind, register its exact API version and kind in the inventory reference table. Use the shared PodSpec handler for the registered Pod and workload layouts. Reference handlers account for the structural fields they interpret. An unclaimed reference-shaped field refuses the manifest, while literal ConfigMap keys and Argo Helm values are interpreted by their respective consumers. Exercise a new handler through `build_inventory` with valid, malformed and unclassified references. To add a release format, define a distinct version and validation boundary, preserve historical bytes and document the verification owner for each generation. Keep subprocesses behind the renderer ports. Changes to package scopes require review of the installed qualification policy.

Run `uv sync --locked` and the checks in the Release handoff workflow. Unit tests disable sockets. Integration tests additionally require the pinned histories and tools described in the README. Both packages use strict mypy, Ruff, a cognitive complexity limit of 15, import contracts, public-interface tests and a hashed dependency audit. The coverage checks require at least 90% of lines and 90% of branches across both packages. Run mutation testing explicitly with the Release handoff workflow's `run_mutation_tests` input. It requires a 90% kill rate across generated private implementation mutants for both packages. Survivors, timeouts and mutants without matching tests count against the score. The job uses public unit tests and the selected in-process integration tests. It retains a count of kills, survivors and mutants without associated tests. The [refusal catalog](handoff-refusals.md) maps typed codes to operator action. The CLI's `--debug` option includes the code and cause type without printing raw responses or credentials. See the [acquisition contract](acquisition-reader.md) for stream acceptance and credential scope.

The Release handoff workflow checks each pull request and each push to main.
Quality, socket-disabled unit tests, installed-wheel verification and two coverage
groups run in parallel. Activation and migration form one group by measured cost.
All other package tests join the second automatically. Both exclude the separate
wheel suite. The combined job checks the test IDs against complete collection
before merging raw branch data. Only the combined report decides the statement
and branch thresholds. Use the slow-test timings in both logs to rebalance the
paths when needed. Publication requires all four verification results.

## Offline OCI candidates

Build the candidate with the same staged Git histories, pinned Helm and kubectl, and offline preparation Pod validator used for a directory publication. Select a Deploy revision containing `enrollmentProject`.

```sh
python -m handoff publish --format oci --release "$DEPLOY_REVISION" --sources "$SOURCES" --output "$LAYOUT"
python -m handoff verify "$LAYOUT" "$DESCRIPTOR_DIGEST"
```

The first command prints the SHA-256 digest of the OCI manifest stored as `descriptor.json`. The layout uses the installed qualification package names. Each workload Application has its own plain JSON directory in W. E contains the namespaces and manual child Applications selecting W. The target supplies the enrolled AppProject for both the root and its children. The installer layer contains the root selecting E, native preparation inputs, the final member index, the delivery policy, the derived handoff and a CycloneDX 1.6 inventory of selected source materials, container image digests and installer inputs. Original Git revisions in the index identify build materials. Source fields on the published Applications identify the OCI content Argo must fetch.

Packing sorts UTF-8 paths, uses regular USTAR entries with mode 0644 and zero owner, group and timestamp, and writes gzip at level 9 with a zero timestamp and empty filename. The publisher verifies the completed graph in private staging before exposing its output directory. Content verification reproduces the inventory and SBOM. Installation also requires Operations approval, signed build provenance, and a current policy. Registry publication and target enrollment have their own acceptance gates.

The immutable selection names the target-provisioned project in `enrollmentProject`. For this checkout it is `perfeng-checkout-439`. Before enrollment, Infrastructure must supply the independently approved project policy and scope; a matching name alone cannot authorize a target. The publisher leaves the selected graph's declaration of that exact project out of E only when its canonical bytes match the selected `externalizedProjectDigest` and refuses other release-provided projects. Under #13, observe the existing enrolled project before root creation and recheck it at the subsequent gates. No target may infer project grants from the retained workload files.

A producer can supply component SBOM references in the immutable selection's `componentSboms` object. Keys are selected CycloneDX component identities; values are digest-addressed OCI evidence references. They appear as external BOM references on the matching component. The current checkout lock supplies source and image identities but no producer SBOM references.

The current candidate `reproduce` and `publish` jobs check out the immutable `${{ github.sha }}` in the [publication workflow](../.github/workflows/publish.yml). The [checker staging action](../.github/actions/stage-preparation-policy/action.yml) compiles `check-preparation-pod` from that tree with Go 1.27.3 and the checked-in `go.mod` and `go.sum`. Both jobs use the selected-release builder without a revision override. It loads the renderer and release selection at the same `GITHUB_SHA` and checks that the Deploy entry in the existing SLSA `resolvedDependencies` has that exact `gitCommit`. That material identifies the checker source and build pins used for the current candidate.

The [uv bootstrap](../.github/actions/stage-uv/action.yml) verifies the
Linux x86-64 archive against the SHA-256 from the [upstream 0.13.7 release](https://github.com/astral-sh/uv/releases/tag/0.13.7)
before extraction or PATH changes. Handoff, mechanism review, both private
acquisition jobs and the candidate builder use that single step. A digest
change needs separate review. Keep locked sync and the hashed audit.

The builder change under #178 does not rotate the historical #68 source or
builder blob. The sign-only preparation step refuses the new wrapper. Before
any further signing, coordinate a separately reviewed builder selection with
Operations under #68 and #180. No prior approval transfers to this tree.

The sign-only jobs load [one policy](../qualification/checkout-signing/policy.json).
Preparation has read permissions and can propose bytes only. After Environment
review, the signer compares the checkout and workflow revisions with the
Operations-held commit before loading any local action. Both jobs check the
descriptor and statement independently. The [Operations procedure](installer-procedure.md#request-a-signature-for-the-reviewed-checkout)
defines the external review and expiry hold.

**Provenance scope.** Against the [SLSA v1.2 Build requirements](https://slsa.dev/spec/v1.2/build-requirements),
the statement identifies the output digest, builder and selected source.
Offline verification checks the signature, identity and inclusion evidence.
These checks cover only part of the requirements. The build supplies the
predicate. This review has not established platform-controlled generation,
completeness of external parameters, isolation from other builds or protection
against forged provenance by build steps. We claim no SLSA Build level.

The historical fixed signing lane explicitly supplies `REVIEWED_SOURCE` to the protected builder. It uses the renderer from that historical tree and verifies the exact previously reviewed descriptor and provenance statement bytes before an Operations signing request.

Given an enrolled trust directory, `python -m handoff resolve-approval "$ENROLLMENT" "$DESCRIPTOR_DIGEST"` prints the policy-authorized descriptor and provenance references. The protected builder generates its attestation predicate from `python -m handoff provenance-predicate "$LAYOUT" "$DESCRIPTOR_DIGEST" --builder "$WORKFLOW_IDENTITY"`. On the laptop, `python -m handoff verify-handoff "$ENROLLMENT" "$DESCRIPTOR_DIGEST" "$CIPHERTEXT" --identity "$AGE_IDENTITY"` checks the independently authorized release and provenance after successful decryption. Keep the enrollment and private identity in Operations custody.
