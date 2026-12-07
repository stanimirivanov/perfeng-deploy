# Kustomize source profile qualification

Deploy retains its recursive source checks and Application override handling. The
delegation pilot preserved the pinned release byte for byte and still refused
several unsupported fixtures. It also published a candidate from a nested
Kustomization containing a field outside Deploy's approved profile and from a
nested directory reference that Deploy rejects. Local process confinement did
not preserve the source policy.

## Publication boundary

The public publisher reads the Deploy selection from an immutable commit. It
extracts each selected Environment or Kubernetes Git tree into a private
directory, traverses the manual Argo Application graph and uses a bounded child
process with a reduced environment to render each source. Deploy applies the
Application's effective Kustomize overrides before invoking kubectl. The
retained bundle carries the rendered manifests, preparation and derived
operator handoff. The offline verifier checks the retained files and derives
the handoff again.

The qualification compared baseline
`cc402d85af3ca76095241820e878fe09ebaa598b` with that implementation inside
Bubblewrap and with the [delegation patch](kustomize-profile-pilot.patch) inside
the same boundary. The patch preserves the root field allowlist, Application
override handling and ambiguous-merge refusal. It removes recursive traversal
and preflight checks for resource, patch and generator paths. Every comparison
used the public `publish` and `verify` APIs. The probe wrapped only the real
kubectl launch at the subprocess boundary. Git and the separate Helm renderer
used their normal publication route.

The pinned Linux amd64 kubectl was v1.35.0 with embedded Kustomize v5.7.1 and
SHA-256 `a2e984a18a0c063279d692533031c1eff93a262afcc0afdc517375432d060989`.
All three runs selected the same Deploy commit and pinned component inputs.
They returned
`sha256:fde49ae72c883988a565c1eda0c03472e1a3cff05f4b180da395280085948fe8`,
with six matching raw Kustomize stdout digests and 52 byte-identical retained
files, including the derived handoff. Each passed offline verification.

## Local confinement control

Bubblewrap 0.11.1 mounted the renderer binary, the extracted source tree and
`/dev/null`, all read-only. The process had a fresh mount root and user,
network, PID, IPC and UTS namespaces. Further user namespace creation was
disabled, capabilities were dropped and the process inherited only the
publisher's captured standard streams. The namespace exposed no parent network
interfaces or sockets and had only its own loopback. The tested mount set
contained no Git, Helm, shared source history or output directory. [Bubblewrap
namespace and mount behavior](https://github.com/containers/bubblewrap/blob/main/README.md#sandboxing)
and [Linux network namespace
isolation](https://man7.org/linux/man-pages/man7/network_namespaces.7.html).

An unrestricted static control child read both the selected file and an
adjacent synthetic scratch canary. It delivered one byte to each of two active
parent listeners on IPv4 loopback, one TCP and one UDP. The same child with the
same launcher as kubectl could read the selected file and could not read the
outside canary or connect to the TCP listener. The UDP send succeeded in its
private namespace, but the parent listener received no datagram. The observed
endpoint controls used IPv4 only. The namespace design isolates host interfaces,
routing and IPv4 and IPv6 stacks. No test targeted a live service or examined
any real file outside the selected tree.

The managed command sandbox denied parent socket creation and Linux namespace
creation. The approved local tool mode ran the tests successfully as an
ordinary user. The project's `ubuntu-24.04` hosted runner was never used for
the pilot. Its Bubblewrap version, kernel configuration and user namespace
policy therefore remain unqualified.

## Profile cases

Each case used a separate synthetic immutable Environment pin selected by an
immutable Deploy commit. Every refusal left the publication output absent.
The positive case checked the exact retained data, Argo ownership, workload
stage and namespace as well as equality of the published files.

| Case | Current Deploy | Confined delegation |
| --- | --- | --- |
| Local ConfigMap, nested resources, generator file and env inputs, nested patch, and effective Application namespace, prefix and inline patch | Publishes | Same retained bytes and handoff |
| Missing nested resource | Refuses in preflight | kubectl refuses |
| Self-referencing resource | Refuses the path in preflight | kubectl refuses |
| Remote resource addressed to loopback | Refuses the path in preflight | Child refuses under the isolated launch |
| File in the parent directory of a nested Kustomization | Refuses the path in preflight | kubectl refuses with its default file-load restriction |
| Sibling directory referenced through a parent segment inside the extracted tree | Refuses the path in preflight | Publishes with the sibling resource |
| Missing generator or nested patch input | Refuses in preflight | kubectl refuses |
| Missing patch referenced by an effective Application override | Refuses in preflight | kubectl refuses |
| Nested built-in `labels` field outside the approved profile | Refuses the field in preflight | Publishes with the synthetic label |
| Nested external plugin declaration or Helm inflation | Refuses the field in preflight | kubectl refuses with the default flags |
| Ambiguous committed and Application `namePrefix` | Refuses the merge | Same refusal from the retained Deploy merge check |

The matching refusals show which individual cases the pinned tool can handle.
The kubectl command accepts a Git URL as an input and its default load
restriction concerns file loading. The remote failure under confinement
therefore provides no equivalent preflight policy on its own. Kustomize
acceptance also permits native features beyond the versioned Deploy profile.
[kubectl kustomize command reference](https://kubernetes.io/docs/reference/kubectl/generated/kubectl_kustomize/).

## Maintenance and reproduction

The measured patch changes four lines and deletes 32 in the renderer. Adopting
it would add a Bubblewrap launcher and package/version selection, fail-closed
capability checks, and installation or provisioning on each supported publisher
host. Operators would need a host that permits the required Linux namespaces.
Deploy would still need recursive checks for nested fields and paths, and
explicit Application merge rules. The policy counterexamples and the unqualified hosted
runner both prevent adoption.

The [probe](kustomize-profile-probe.py) is an opt-in reproduction outside the
normal publisher, installation and CI workflows. On a local Linux amd64 host
with Bubblewrap, a C compiler and static libc, use the staged public histories,
kubectl and Helm from the existing publisher procedure. Put pinned Helm on
`PATH` and pass the pinned kubectl binary explicitly.

```bash
uv run --locked --extra publisher python docs/kustomize-profile-probe.py \
  "$PERFENG_SOURCES" "$(command -v kubectl)"
```

The probe makes a temporary copy of the exact baseline, applies the patch to a
separate copy and creates the synthetic pins in temporary local clones. A
failed positive control stops the probe before publishing. The repository's
publisher and its CI workflow require no sandbox package or policy change.
