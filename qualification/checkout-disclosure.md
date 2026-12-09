# Checkout package disclosure rehearsal

Deploy rebuilt the classified PR #72 checkout twice from source commit `bed61dfaaa62dd968e38b746abe306fb8568c38e`. The control reproduced the retained layout byte for byte. The candidate substitutes the [proposed package selection](checkout-packages.json) in a temporary copy of the publisher's installed package policy. The [owner decision](https://github.com/stanimirivanov/perfeng-deploy/issues/68#issuecomment-7542732044) covers the original 51 files. Operations reviews the delta before authorizing any publication.

| OCI manifest | Classified SHA-256 | Rebuilt SHA-256 |
| --- | --- | --- |
| Workload | `f7c84f3e3425d1df188b05b418e61f83179a5ca0c0786e01f133846c5ef99411` | identical |
| Enrollment | `9bc1cef09632fa3efd2802f3fc6032f05fb7d96f201a4375ea2cad21e82a7c7e` | `742efc483d16e5cca527336df401ff6efc70bfbb703a4a944135f8b5037938ef` |
| Installer descriptor | `0772fac626bf8ff78f5ed0a5ab48ac218eabaace34d1560b8b9f1cc8a8890327` | `4604a48abd071ae40a4556a27627216d8298172fda9a679d91b2b63a33beea2f` |

The [member inventory](checkout-disclosure.tsv) records both digests for every file. All 28 workload members, three Namespaces, eight preparation members, delivery policy and SBOM match. Seven child Applications change only their source repository. The installer root also selects the rebuilt enrollment digest. Seven member hashes change in the payload index, and the handoff records the resulting payload digest. The classified files containing all 50 inventoried embedded items match byte for byte. Credentials, referenced image contents and live target bindings remain outside the layout.

## Reproduce the comparison offline

From the Deploy checkout, use the protected publisher's pinned CPython 3.12.14 distribution and locked publisher dependencies. Set `PACKER_PYTHON` to its absolute Python executable, put the pinned Helm 4.1.4 and kubectl 1.35.0 on PATH, and set `PERFENG_SOURCES` to the directory containing the Environment and Packaging Git histories. The Deploy checkout must contain the selected commit. Tool distribution hashes are in the [candidate action](../.github/actions/stage-candidate/action.yml) and [renderer setup](../.github/actions/stage-render-tools/action.yml).

```sh
.venv/bin/pytest -q tests/qualification_checkout_disclosure.py
```

The test stages only the pinned Python source in its temporary directory, builds and verifies both layouts using the shipped CLI, compares all members and checks the regenerated predicate. The reviewed descriptor digests lock the manifests, configs and compressed layers as well as their contents.

## Provenance and next decision

The unsigned in-toto statement produced with the protected workflow's construction selects `ghcr.io/stanimirivanov/perfeng-deploy/releases@sha256:4604a48abd071ae40a4556a27627216d8298172fda9a679d91b2b63a33beea2f`. Its statement SHA-256 is `a63ad6d2b8dc243efcae47f9dd4a58f21b5f8098dce11b68b056f483719b835d`. The predicate contains the expected publisher workflow identity, target APIs, five Git materials and two render-tool hashes. Both builds produce the same predicate. It does not record the substituted package policy. The local statement demonstrates subject binding only.

Before signing, the protected producer needs a reviewed, versioned package selection that reproduces the intended layout and identifies the actual build inputs. If that changes the release revision or descriptor, repeat the disclosure comparison on those exact bytes. Operations must authorize the final descriptor and review the detached proof before either is published. Then #12 and #13 can qualify anonymous installer and cold Argo reads by digest. Keep the existing private delivery route and production gate until their respective exit criteria pass.
