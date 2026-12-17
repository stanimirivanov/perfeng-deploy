# Kustomize source profile decision

Deploy retains recursive source checks and validates the effective Argo
Application overrides before invoking kubectl. At baseline
`cc402d85af3ca76095241820e878fe09ebaa598b`, delegating nested checks to
kubectl v1.35.0 (Kustomize v5.7.1) inside Bubblewrap 0.11.1 produced the same
52 retained files for the pinned release. All six raw Kustomize outputs
matched and the release verified offline.

Two synthetic sources distinguished the policies. Confined kubectl rendered
a nested Kustomization using the built-in `labels` field and a nested
`../sibling` resource naming a directory inside the extracted tree. Deploy
refuses both before invoking kubectl. The local confinement controls passed.
The hosted publisher runner was never qualified for Bubblewrap.

[Original reproduction instructions](https://github.com/stanimirivanov/perfeng-deploy/blob/b2734ec86432c79b6ac5ed66d8ad8aff6491ae0e/docs/kustomize-profile-qualification.md)
· [Delegation patch](https://github.com/stanimirivanov/perfeng-deploy/blob/b2734ec86432c79b6ac5ed66d8ad8aff6491ae0e/docs/kustomize-profile-pilot.patch)
· [Qualification probe](https://github.com/stanimirivanov/perfeng-deploy/blob/b2734ec86432c79b6ac5ed66d8ad8aff6491ae0e/docs/kustomize-profile-probe.py)
