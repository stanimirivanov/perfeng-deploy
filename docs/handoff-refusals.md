# Handoff refusal catalog

| Code | Operator action |
| --- | --- |
| `policy-freshness` | Operations must renew the selected policy before retry. |
| `checkout-host` | Restore the stated host prerequisite and repeat preflight. |
| `checkout-access` | Infrastructure must check the enrolled target and scoped access. |
| `input-output` | Verify source readability, the output path and transport availability. |
| `invalid-input` | Check required fields and argument formats. |
| `invalid-json` | Supply valid UTF-8 JSON. |
| `json-object-required` | Supply a JSON object at the top level. |
| `duplicate-json-field` | Remove duplicate object keys. |
| `non-finite-json-number` | Supply a finite JSON number. |
| `render-source` | Verify the selected immutable source and render tools. |
| `registry-refused` | Verify the package, pull grant and approved descriptor. |
| `bundle-integrity` | Obtain the complete approved bundle and verify its digest. |
| `inventory-refused` | Review the selected manifest and its delivery classification. |
| `deadline-exceeded` | Check connectivity and the encryptor before retrying. |
| `migration-hold` | Do not resubmit. Reconcile the original claim, Job audit and database effect with Infrastructure and Database. |
