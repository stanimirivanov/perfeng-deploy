# Where the named checkout lost SeaweedFS server authorization

**TL;DR.** The first named checkout preview selected a chart that requires an external server Secret. Its operator handoff said only to verify scoped SeaweedFS credentials. The later preparation instructions named the bucket client's credential and required an already-Ready server. On a fresh target an installer still had to discover the second Secret, find its authorized producer and arrange delivery before foundation sync. This trace establishes the missing instruction. It provides no live failure count or elapsed-time measurement. [First named handoff][first] · [Preparation handoff][handoff]

## From chart selection to first client

| Consumer and deadline | Required input in `perf-platform` | Evidence |
| --- | --- | --- |
| SeaweedFS Pod, before the approved foundation sync | Immutable Secret `perfeng-s3-server-auth-v3`, key `s3.json`. The named Application selects chart revision `8a61a8e` with release name only. The template fixes the Secret name and key directly. The Pod mounts it read-only at `/run/s3-auth`, checks for a nonempty file and passes it to `weed server -s3.config`. Missing Secret or key prevents the required mount. | [Application][app] · [Chart defaults][values] · [Volume][volume] · [Mount][mount] · [Server invocation][server] |
| Native bucket preparation Job, after SeaweedFS is Ready | Secret `perfeng-s3-auth`, keys `access-key` and `secret-key`. The Job authenticates an S3 client. Supplying this pair alone cannot satisfy the server volume reference. | [Job renderer][renderer] · [Client bindings][client] · [Preparation order][order] |

The documented local producer builds the server configuration from the unchanged bootstrap identity and the restricted uploader identity and policy. Local `task bootstrap` calls `object_store.py bootstrap --execute` before GitOps reconciliation. That operation calls `storage_access.ensure_credentials(create=True)`. The helper checks retained identities and uses Kubernetes create with private stdin for an absent server Secret. The later `storage_access.py --execute` call verifies restricted access with `create=False`. The local writer selects `kind-perfeng-local`. Its target and credential lifecycle do not give it authority for checkout-439. [Storage contract][contract] · [Task order][task] · [Bootstrap caller][bootstrap] · [Secret writer][writer] · [Verifier][verifier] · [Context][context]

For the named target the reviewed root must first establish the intended namespace. An authorized private handoff must place the server Secret there before the separately approved SeaweedFS sync. Storage verifies the approved storage identities and inspects the tracked Ready Pod, PVC, bound PV and service endpoints with the other preparation owners. The installer's documented Job-create permission grants no Secret-create authority. The published sources leave the named Secret producer and Kubernetes writer unidentified. Storage and Operations must confirm who prepares the matching identities and who may create or verify that Secret on this target. Keep values with their authorized custodians and use only non-secret references in the handoff inventory. [Named activation][activation] · [Owner observations][owners] · [Installer permissions][permissions]

## Where the handoff diverged

- The v3 server reference already existed at `a0014fb`. The adjacent fresh-install guide at `c7e71d0` named server, bootstrap and uploader Secrets separately. It directed delivery after namespace creation and before waiting for healthy Applications. [Historical chart][oldchart] · [Adjacent handoff][adjacent]
- The first named procedure at `1f173f7` retained the same selected chart but reduced the storage handoff to scoped credentials. At `9c66d4f` the new out-of-band preparation table listed only the bootstrap credential for storage. At `cd4f392` the omission persisted. This bounds the loss to the introduction of the named procedure, with no evidence of a prior complete named version. The adjacent checkout's root and sync defaults differ, so its timeline needs translation to the named manual sync gate. [First selection][firstapp] · [First named handoff][first] · [First preparation inventory][firstprep] · [Audited inventory][handoff] · [Named sync gate][activation]
- The named offline review renders child Application declarations and selects payloads for PostgreSQL and Control Plane. It can succeed without resolving the SeaweedFS volume against the handoff. The named preparation fixture supplies synced Applications and Ready server/proxy responses, then expects a GET-only verification to report the bucket as next. The separate chart integration fixture explicitly creates the synthetic server Secret and waits for the real rollout. Each tests its own consumer after the missing delivery step. [Preview inputs][preview] · [Helm renders][renders] · [Fixture setup][fixture] · [Ready responses][ready] · [Preparation assertion][assertion] · [Chart fixture][integration]

## Prevention and retirement

Deploy owns the qualification test design. Environment owns the legacy chart and procedure. Two hand-written checkout inventories repeated the input selection, while the named chart render and preparation verification did not connect it to the named handoff. The named preview already runs `kubectl kustomize` and `helm template`. Environment can extend that review to render the selected SeaweedFS chart and check its required references against the pre-sync handoff. The preparation verifier starts after reconciliation. Deploy can require the same comparison of a published candidate. The existing local credential builder and chart fixture each produce inputs in their own scope. Neither authorizes a second named writer.

| Offline acceptance at the published named handoff | Expected observation |
| --- | --- |
| Keep other prerequisites satisfied. Render the selected chart and bucket Job offline and compare the external Secret references with a synthetic, value-free inventory containing just the client contract for storage. | Refuse before foundation sync. Identify `perf-platform/Secret/perfeng-s3-server-auth-v3`, missing key contract `s3.json`, consumer SeaweedFS and pre-sync deadline. Make zero API calls or mutations. A same-named entry in another namespace or a server entry lacking the key also fails. |
| Add the distinct immutable server Secret descriptor with its key in the right namespace and retain the bootstrap client pair. | Both consumers resolve their required references. The pre-sync inventory gate passes without emitting credentials. This establishes reference coverage only. |

M3 can retire the installer's manual lookup in the adjacent guide once the named procedure identifies the authorized delivery route and both offline cases pass. Keep the existing local writer for its callers. In separately approved qualification, Storage verifies actual readiness and scoped access, and the installer exercises the preparation verifier against the observed target. Offline reference matching cannot establish matching live credentials, an independent install or a successful Run. [Foundation verifier][health] · [Independent install][independent]

[first]: https://github.com/stanimirivanov/perfeng-environment/blob/1f173f77635f62ad5604351002385b057301fc1c/docs/named-checkout-preview.md#L192-L200
[handoff]: https://github.com/stanimirivanov/perfeng-environment/blob/cd4f3927e0a19895d8e1149321bf557e7d13c533/docs/named-checkout-preview.md#L515-L534
[app]: https://github.com/stanimirivanov/perfeng-environment/blob/cd4f3927e0a19895d8e1149321bf557e7d13c533/gitops/environments/checkout-439/seaweedfs-application.yaml#L11-L27
[values]: https://github.com/stanimirivanov/perfeng-environment/blob/8a61a8e02733dc90214bc94eca9de36f7862a3ae/charts/seaweedfs/values.yaml#L1-L4
[volume]: https://github.com/stanimirivanov/perfeng-environment/blob/8a61a8e02733dc90214bc94eca9de36f7862a3ae/charts/seaweedfs/templates/statefulset.yaml#L115-L120
[mount]: https://github.com/stanimirivanov/perfeng-environment/blob/8a61a8e02733dc90214bc94eca9de36f7862a3ae/charts/seaweedfs/templates/statefulset.yaml#L85-L90
[server]: https://github.com/stanimirivanov/perfeng-environment/blob/8a61a8e02733dc90214bc94eca9de36f7862a3ae/charts/seaweedfs/templates/statefulset.yaml#L48-L62
[renderer]: https://github.com/stanimirivanov/perfeng-environment/blob/cd4f3927e0a19895d8e1149321bf557e7d13c533/scripts/gitops.py#L1220-L1232
[client]: https://github.com/stanimirivanov/perfeng-environment/blob/cd4f3927e0a19895d8e1149321bf557e7d13c533/gitops/release-workflows/prepare-bucket.yaml#L51-L61
[order]: https://github.com/stanimirivanov/perfeng-environment/blob/cd4f3927e0a19895d8e1149321bf557e7d13c533/docs/named-checkout-preview.md#L648-L652
[contract]: https://github.com/stanimirivanov/perfeng-environment/blob/cd4f3927e0a19895d8e1149321bf557e7d13c533/docs/storage-access.md#L46-L66
[task]: https://github.com/stanimirivanov/perfeng-environment/blob/cd4f3927e0a19895d8e1149321bf557e7d13c533/Taskfile.yml#L10-L27
[bootstrap]: https://github.com/stanimirivanov/perfeng-environment/blob/cd4f3927e0a19895d8e1149321bf557e7d13c533/scripts/object_store.py#L251-L278
[writer]: https://github.com/stanimirivanov/perfeng-environment/blob/cd4f3927e0a19895d8e1149321bf557e7d13c533/scripts/storage_access.py#L179-L209
[verifier]: https://github.com/stanimirivanov/perfeng-environment/blob/cd4f3927e0a19895d8e1149321bf557e7d13c533/scripts/storage_access.py#L268-L279
[context]: https://github.com/stanimirivanov/perfeng-environment/blob/cd4f3927e0a19895d8e1149321bf557e7d13c533/scripts/cluster.py#L15-L17
[activation]: https://github.com/stanimirivanov/perfeng-environment/blob/cd4f3927e0a19895d8e1149321bf557e7d13c533/docs/named-checkout-preview.md#L179-L187
[owners]: https://github.com/stanimirivanov/perfeng-environment/blob/cd4f3927e0a19895d8e1149321bf557e7d13c533/docs/named-checkout-preview.md#L401-L424
[permissions]: https://github.com/stanimirivanov/perfeng-environment/blob/cd4f3927e0a19895d8e1149321bf557e7d13c533/docs/named-checkout-preview.md#L639-L646
[oldchart]: https://github.com/stanimirivanov/perfeng-environment/blob/a0014fb5b81e11fff9dfd1167a4a27fcd6a276c4/charts/seaweedfs/templates/statefulset.yaml#L111-L116
[adjacent]: https://github.com/stanimirivanov/perfeng-environment/blob/c7e71d0cb966ef8fe93aea00da10da09f566f50f/docs/checkout-fresh-install.md#L99-L113
[firstapp]: https://github.com/stanimirivanov/perfeng-environment/blob/1f173f77635f62ad5604351002385b057301fc1c/gitops/environments/checkout-439/seaweedfs-application.yaml#L11-L27
[firstprep]: https://github.com/stanimirivanov/perfeng-environment/blob/9c66d4fe71cfa0cd1633cf4a0c629d2dd2507797/docs/named-checkout-preview.md#L253-L265
[preview]: https://github.com/stanimirivanov/perfeng-environment/blob/cd4f3927e0a19895d8e1149321bf557e7d13c533/docs/named-checkout-preview.md#L92-L105
[renders]: https://github.com/stanimirivanov/perfeng-environment/blob/cd4f3927e0a19895d8e1149321bf557e7d13c533/docs/named-checkout-preview.md#L151-L158
[fixture]: https://github.com/stanimirivanov/perfeng-environment/blob/cd4f3927e0a19895d8e1149321bf557e7d13c533/tests/test_named_preparation_book.py#L90-L108
[ready]: https://github.com/stanimirivanov/perfeng-environment/blob/cd4f3927e0a19895d8e1149321bf557e7d13c533/tests/test_named_preparation_book.py#L128-L163
[assertion]: https://github.com/stanimirivanov/perfeng-environment/blob/cd4f3927e0a19895d8e1149321bf557e7d13c533/tests/test_named_preparation_book.py#L349-L360
[integration]: https://github.com/stanimirivanov/perfeng-environment/blob/cd4f3927e0a19895d8e1149321bf557e7d13c533/tests/integration/release-workflows/seaweedfs-chart.sh#L50-L71
[health]: https://github.com/stanimirivanov/perfeng-environment/blob/cd4f3927e0a19895d8e1149321bf557e7d13c533/scripts/named_install_foundations.py#L292-L311
[independent]: https://github.com/stanimirivanov/perfeng-environment/issues/443
