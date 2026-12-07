# Installer release procedure

Use the trusted Deploy descriptor digest supplied with the approved candidate.
Verify the retained publication before using its root or preparation members.

```sh
python -m handoff verify "$RELEASE_DIRECTORY" "$DESCRIPTOR_DIGEST"
```

Record the descriptor digest alongside the target approval. For a current-format
rollback candidate, verify its own descriptor digest using the same command.
The verifier requires the runtime-template policy carried in that candidate. The retained root
is the manual Argo Application. Its source identifies the immutable graph.
The payload index records each member’s stage, effective namespace and owner.
After separately approved root enrollment and foundation sync, use the
installer-owned members in index order: the preparation ConfigMap, followed by
bucket, database roles, Keycloak database, migration, schema qualification,
runtime grants and execution registry. Use the verified handoff for required
external objects, key names and delivery deadlines. Supply private values
through the approved target route.

This release procedure covers offline verification and selection of the
installer's inputs. Live submission and recovery of interrupted writes in the
Deploy installer are tracked in [#21](https://github.com/stanimirivanov/perfeng-deploy/issues/21).
Argo qualification is tracked in [#13](https://github.com/stanimirivanov/perfeng-deploy/issues/13).
Perfeng Environment owns legacy deployment, historical verification and resume
of interrupted legacy installations.
