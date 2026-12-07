# Release selection schema pilot

The pilot evaluated a bundled Draft 2020-12 schema for Deploy's release selection and target settings. Keep the existing selection checks. The trial shared the target rules across publication and direct graph calls, but the code needed to preserve diagnostics and package boundaries outweighed the duplication it removed. [Issue #30](https://github.com/stanimirivanov/perfeng-deploy/issues/30)

## Maintenance comparison

| Change in the [trial patch](selection-schema-pilot.patch) | Physical lines |
| --- | ---: |
| Existing publication shape checks removed | 14 |
| Existing graph target checks removed | 3 |
| Bundled JSON Schema added | 39 |
| Offline loader, validator and refusal adapter added | 67 |

The counts exclude callers and packaging. Publication and the direct graph entry point use separate document shapes and share the target and non-empty name definitions. The general Python shape helpers remain in use across rendering, inventory and retained verification. The graph traversal, immutable Git selection and manual sync checks stay in their owning code. Release verification continues to own the retained payload's runtime-template policy and format rules.

The adapter uses the validation keyword and path to keep values out of refusal text. A single generic message would lose the existing reasons and the distinction between `invalid-input` and `render-source`. A small reason map and an explicit registry preserve those details and confine reference resolution to local schemas. The #30 lock pins `jsonschema` 4.26.0. Its installed wheel contained neither a typing marker nor stubs, and the trial failed strict mypy with `import-untyped`. An adopted adapter would also need a typing solution. [Error fields](https://python-jsonschema.readthedocs.io/en/v4.26.0/errors/) · [Offline registry behavior](https://python-jsonschema.readthedocs.io/en/v4.26.0/referencing/) · [Pinned release](https://pypi.org/project/jsonschema/4.26.0/)

## Observed behavior

- The two publication runs selected `55e6c55b9beb7e7c32d24c7aa60f89a71ecea737` from a temporary Deploy clone with the reviewed component pins, CPython 3.12.14, kubectl 1.35.0 and Helm 4.1.4. All 52 files, including the descriptor, payload index, retained manifests and handoff, matched byte for byte. Both commands printed `sha256:b212ab871a74a565155ef0a750067f2ee8fccd8d342d2512ff6b26ee80deea9e`. Offline verification reproduced the handoff bytes.
- The [contract probe](selection-schema-probe.py) exercised 53 isolated and combined cases through `publish` and `graph` with socket connections denied. The installed trial wheel contained the schema and reproduced the same results. Each refusal records its code, optional location and safe reason. Single-field structural refusals kept their reasons and codes while gaining field paths such as `selection.target.apiVersions[0]`. Duplicate keys, `NaN` and overflowed floats still failed strict decoding with their original codes. Boolean, integer and floating-point values all failed the string checks for capabilities. For an explicit `automated.enabled` value, only the literal Boolean `False` disabled automatic sync. A missing or malformed selection produced no completed publication.
- Direct graph calls with `root`, `target` and `foundationApplications` worked with the publisher dependencies loaded. Omitted and empty `apiVersions` also worked. The trial gave typed input refusals for missing graph keys where the current code raises `KeyError`, and refused tuple-valued foundations that the current direct API accepts. When the target and delivery policy were both malformed, the trial reported the target first and the current code reported the delivery policy first.
- The public `render_release` result at baseline includes the rendered root in both `ReleaseInputs.root` and `ReleaseInputs.selection["root"]`. The trial dropped the `root` key from `selection` and still returned the rendered root in `ReleaseInputs.root`. The published release contents matched because retention reads that dedicated field. Keeping the current checks preserves the existing `selection` shape.
- A PyYAML-only environment imported the public package and verified the retained handoff with both implementations. The acquisition CLI reached its expected pipe precondition in each environment. Direct graph invocation worked at baseline and required the publisher extra in the trial. Current-format rollback verification and the refusal for an older payload lacking an explicit runtime-template policy passed against the trial wheel.

## Reproduce the publication and API comparisons

Run this from the review checkout after `uv sync --locked --extra publisher`, with `PERFENG_SOURCES` and the render tool `PATH` set as described in the [README](../README.md). The patch is applied in a temporary clone with the same selected Git object in both runs.

```sh
set -eu
trial=$(mktemp -d)
revision=55e6c55b9beb7e7c32d24c7aa60f89a71ecea737
patch=$PWD/docs/selection-schema-pilot.patch
probe=$PWD/docs/selection-schema-probe.py
python=$PWD/.venv/bin/python
git clone --quiet --local --no-hardlinks --no-checkout . "$trial/deploy"
git -C "$trial/deploy" checkout --quiet --detach "$revision"
export PYTHONPATH="$trial/deploy/src"
"$python" -P -m handoff --release "$revision" --sources "$PERFENG_SOURCES" \
    --output "$trial/before" > "$trial/before.digest"
"$python" -P "$probe" "$trial/deploy" "$revision" "$PERFENG_SOURCES" \
    > "$trial/before.tsv"
git -C "$trial/deploy" apply --unidiff-zero "$patch"
"$python" -P -m handoff --release "$revision" --sources "$PERFENG_SOURCES" \
    --output "$trial/after" > "$trial/after.digest"
"$python" -P "$probe" "$trial/deploy" "$revision" "$PERFENG_SOURCES" \
    > "$trial/after.tsv"
cmp "$trial/before.digest" "$trial/after.digest"
diff -qr "$trial/before" "$trial/after"
"$python" -P -m handoff verify "$trial/after" "$(cat "$trial/after.digest")" \
    > "$trial/verified.json"
cmp "$trial/after/handoff.json" "$trial/verified.json"
diff -u "$trial/before.tsv" "$trial/after.tsv" || test "$?" -eq 1
```
