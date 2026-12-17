# Release selection schema decision

Deploy keeps the existing selection checks for publication and direct graph
calls. At baseline `55e6c55b9beb7e7c32d24c7aa60f89a71ecea737`, the Draft
2020-12 trial removed 17 lines of shape checks and added 39 lines of schema
and 67 lines of offline validation and diagnostic handling. It also introduced
a publisher dependency for direct graph calls and changed the selection
returned by `render_release`.

All 52 retained files matched byte for byte and verified offline. The probe
exercised 53 cases through publication and graph calls. Differences between
the before and after TSV files required human inspection. The comparison
accepted a diff exit status of 1, including changes in refusal paths, accepted
inputs and which error appeared first.

[Original reproduction instructions](https://github.com/stanimirivanov/perfeng-deploy/blob/73709580bd991952668c64885ff34fdcb71dfd50/docs/selection-schema-pilot.md)
· [Trial patch](https://github.com/stanimirivanov/perfeng-deploy/blob/73709580bd991952668c64885ff34fdcb71dfd50/docs/selection-schema-pilot.patch)
· [Contract probe](https://github.com/stanimirivanov/perfeng-deploy/blob/73709580bd991952668c64885ff34fdcb71dfd50/docs/selection-schema-probe.py)
