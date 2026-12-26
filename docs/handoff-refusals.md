# Handoff refusal catalog

| Code | Operator action |
| --- | --- |
| `policy-freshness` | Operations must renew the selected policy before retry. |
| `checkout-host` | Restore the stated host prerequisite and repeat preflight in a fresh shell. |
| `checkout-access` | Infrastructure must check the enrolled target and scoped access. |
| `foundation-internal` | Retain the session and original attempt. Contact Deploy before recovery and do not resubmit. |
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
| `job-pending` | Infrastructure must retain the claim, Job UID and audit. Wait for the original Job to finish, then repeat the same check. Do not resubmit. |
| `job-invalid` | Infrastructure must reconcile the original Job UID, status and CREATE audit. Keep the claim sealed. Do not resubmit. |
| `job-failed` | Infrastructure and Database must retain the Job, logs, claim and audit and resolve any partial effects. Do not resubmit. |
| `job-audit` | Infrastructure must retain the spent claim and Job UID, restore the signed CREATE audit witness and repeat the check. Do not resubmit. |
| `database-observation` | Retain the session and original attempt. Database must reconcile the PostgreSQL observation before readback. Do not resubmit. |
| `database-login` | Database must retain the claim, Job UID and audit and reconcile TLS, login and privileges before readback. Do not resubmit. |
| `migration-hold` | Do not resubmit. Reconcile the original claim, Job audit and database effect with Infrastructure and Database. |
