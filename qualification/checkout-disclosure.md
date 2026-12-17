# Checkout package disclosure rehearsal

From Deploy commit `bed61dfaaa62dd968e38b746abe306fb8568c38e`, the rehearsal builds one control and two candidates in separate output directories. The control reproduces the retained PR #72 layout byte for byte. The two candidate builds independently reproduce the same installer descriptor below. Only the candidate builds substitute the [reviewed package selection](checkout-packages.json) in a temporary copy of the publisher.

The agenda's `perfeng-deploy/argo` and `perfeng-deploy/releases` are shorthand under GHCR owner `stanimirivanov`. The exact Argo package is `ghcr.io/stanimirivanov/perfeng-deploy/argo`. The exact installer package and provenance subject repository is `ghcr.io/stanimirivanov/perfeng-deploy/releases`. The [disclosure decision](https://github.com/stanimirivanov/perfeng-deploy/issues/68#issuecomment-7542732044) covers the original 51 files. Operations reviews the changes below before authorizing publication.

| OCI manifest | Classified SHA-256 | Rebuilt SHA-256 |
| --- | --- | --- |
| Workload | `f7c84f3e3425d1df188b05b418e61f83179a5ca0c0786e01f133846c5ef99411` | identical |
| Enrollment | `9bc1cef09632fa3efd2802f3fc6032f05fb7d96f201a4375ea2cad21e82a7c7e` | `742efc483d16e5cca527336df401ff6efc70bfbb703a4a944135f8b5037938ef` |
| Installer descriptor | `0772fac626bf8ff78f5ed0a5ab48ac218eabaace34d1560b8b9f1cc8a8890327` | `4604a48abd071ae40a4556a27627216d8298172fda9a679d91b2b63a33beea2f` |

## What changed in the ten members

The [digest inventory](checkout-disclosure.tsv) records the control and candidate SHA-256 and candidate byte count for 51 members and three OCI manifests. The seven indexed child files below each have exactly one changed field, `spec.source.repoURL`. Its old value was `oci://ghcr.io/stanimirivanov/registry-qualification-a-retained/argo`; its new value is `oci://ghcr.io/stanimirivanov/perfeng-deploy/argo`. Each child still selects the workload digest above.

| Enrollment member | Child | Changed field in installer `payload.json` |
| --- | --- | --- |
| `root/0006.json` | console | `members[6].digest` |
| `root/0014.json` | control-plane | `members[14].digest` |
| `root/0020.json` | https | `members[20].digest` |
| `root/0024.json` | keycloak | `members[24].digest` |
| `root/0029.json` | postgres | `members[29].digest` |
| `root/0033.json` | sample-sut | `members[33].digest` |
| `root/0037.json` | seaweedfs | `members[37].digest` |

The three changed installer members are:

- `payload.json` changes the seven digest fields listed above. Their exact old and new values are the corresponding enrollment member hashes in the TSV.
- `root.json` makes the same repository change as the children. Its `spec.source.targetRevision` moves from the classified enrollment digest to the rebuilt enrollment digest in the first table.
- `handoff.json` changes only `release.payloadDigest`, from `sha256:69a08a645a201b138b4886a7b4d7b92ec4fbce46296c01ab810632d2a03a29ae` to `sha256:75f3b847a89f6e0bdca66cf752b288177eef4bacec986b8f39cc670f1580dbe5`.

All 28 workload members, three Namespaces, eight preparation members, the delivery policy and the SBOM remain byte-identical. The classification counted 45 top-level Kubernetes `data` values and five multiline `command` or `args` entries as embedded items. Their enclosing six ConfigMaps, four Jobs and one StatefulSet all match. The image-reference inventory and the payload digest field in `handoff.json` are separate from that count. Populated credentials, image contents and live target bindings remain outside the layout.

## Reproduce the comparison offline

From the Deploy checkout, use the protected publisher's pinned CPython 3.12.14 distribution and locked publisher dependencies. Set `PACKER_PYTHON` to its absolute Python executable, put the pinned Helm 4.1.4 and kubectl 1.35.0 on PATH, and set `PERFENG_SOURCES` to the directory containing the Environment and Packaging Git histories. The current Deploy checkout must contain `bed61dfaaa62dd968e38b746abe306fb8568c38e` locally. The Environment and Packaging checkouts must contain the graph and chart revisions pinned by that commit. The test archives the historical publisher into a temporary directory, reads the reviewed checkout allowlist from this checkout, and compares the generated inventory with the tracked TSV. The control and candidates use the same distributions as the original publisher. The CPython and Helm archive hashes and kubectl binary hash matched the [publisher pin](https://github.com/stanimirivanov/perfeng-deploy/blob/bed61dfaaa62dd968e38b746abe306fb8568c38e/.github/actions/stage-candidate/action.yml) and [renderer pins](https://github.com/stanimirivanov/perfeng-deploy/blob/bed61dfaaa62dd968e38b746abe306fb8568c38e/.github/actions/stage-render-tools/action.yml) at the retained revision. The Helm executable also matched its archive member byte for byte.

```sh
.venv/bin/pytest -q tests/qualification_checkout_disclosure.py
```

Each build runs the pinned host CLI's `handoff verify <layout> <digest>` and regenerates the SLSA predicate. This checks local OCI content. The unprivileged, network-disabled verifier image with read-only inputs and no Docker socket requires its own [#69 host preflight](https://github.com/stanimirivanov/perfeng-deploy/issues/69).

## Provenance and next decision

The unsigned in-toto statement produced with the protected workflow's construction selects `ghcr.io/stanimirivanov/perfeng-deploy/releases@sha256:4604a48abd071ae40a4556a27627216d8298172fda9a679d91b2b63a33beea2f`. Its statement SHA-256 is `a63ad6d2b8dc243efcae47f9dd4a58f21b5f8098dce11b68b056f483719b835d`. The predicate contains the expected publisher workflow identity, target APIs, five Git materials and two render-tool hashes. All three builds produce identical predicate bytes. The local package-policy substitution falls outside the Deploy Git revision recorded in that predicate. Perfeng Deploy owns the [pre-signing sourcing and reproduction criteria](https://github.com/stanimirivanov/perfeng-deploy/issues/68#issuecomment-7552589831). The protected publisher must consume the selection from the recorded Git material and reproduce the reviewed graph. A new descriptor needs its own disclosure review.

The [#12 trust contract](https://github.com/stanimirivanov/perfeng-deploy/issues/12) signs one statement whose sole subject is installer descriptor D. The installer verifies that signature, the builder and issuer, and the separate Operations approval. D hashes its config, which pins the fully qualified enrollment E and workload W references. The installer checks their bytes and the root and child sources against those references. This covers E and W transitively. Argo consumes those pins; signature and approval enforcement belong at the protected installer/activation boundary. [#13](https://github.com/stanimirivanov/perfeng-deploy/issues/13) must show cold Argo reads resolve those objects and reject a substituted source before reconciliation. This rehearsal exercised local content and inspected an unsigned statement. Signed public delivery and live Argo acceptance remain open.

Operations must authorize the final descriptor and review the detached proof before public promotion. Production remains gated.
