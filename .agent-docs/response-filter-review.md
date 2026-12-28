# Challenger review: client-defined response field filters

Reviewed commit: `ba7d7d7` (Scope response field rules by path instead of withholding whole replies).

This review checks the path-scoped shape and drop rules against the field-filter goal: apply the enrolled client definition to matching responses and preserve unrelated data and upstream status.

Verification used direct `check-request` and `filter-response` probes in the loaded broker. Findings 1 and 2 also need an HTTPS daemon fixture with a normalizing upstream and an octet-stream response before they can be called end-to-end verified.

## 1. Non-canonical target paths bypass path-scoped rules (High, accepted)

`inspection-path` strips the query, percent-decodes once and lowercases (`broker/operations.lisp:45-58`). `rule-applies-p` compares that result without normalizing path segments (`broker/operations.lisp:70-78`). `check-request` accepts dot segments and repeated internal slashes (`broker/transport.lisp:93-103`), and the broker forwards the target unchanged.

With a drop rule for `token` scoped by `{"equals":"/token"}`:

```text
/token             -> {"owner":"sam"}                    filtered T
/x/../token        -> {"token":"fresh","owner":"sam"}    filtered NIL
/x/%2e%2e/token    -> {"token":"fresh","owner":"sam"}    filtered NIL
/a//token          -> {"token":"fresh","owner":"sam"}    filtered NIL
```

An upstream or reverse proxy that normalizes these targets can serve a protected route without the matching drop or shape rule. Login token-drop coverage has the same mismatch when the login rule uses `equals`.

Disposition: accepted. Reject ambiguous target paths before dispatch, or canonicalize once and use the same canonical target for forwarding and policy selection. Add end-to-end HTTPS coverage.

## 2. Octet-stream suppresses profile-wide rules (High, accepted)

`json-response-p` explicitly excludes `application/octet-stream` from JSON detection (`broker/operations.lisp:60-68`). Parsing and filtering happen only for a scoped path, `requireJson: true`, or detected JSON (`broker/operations.lisp:104-112`).

With a global `drop` for `token` and `requireJson: false`:

```text
application/json            -> {"owner":"sam"}                    filtered T
application/octet-stream    -> {"token":"fresh","owner":"sam"}    filtered NIL
```

The same bypass skips global shapes. A global shape for `rows` expecting `record-array-or-null` rejected `{"rows":1}` as `filter_failed` with `application/json`, but passed it unchanged with `application/octet-stream`.

Disposition: accepted. Do not let an upstream-selected content type suppress configured field rules. Detect or parse JSON when rules exist, while retaining strict failure for declared JSON or explicit `requireJson`.

## 3. Escaped credential echoes on octet-stream JSON (withdrawn)

The broker should not use credential values for response inspection. Credential values held in memory are for outbound injection only. Field filters are defined by the enrolled schema: match configured names, ancestry and shapes, then remove matching fields regardless of their values.

This finding assumed the broker should compare response values with known credentials to detect escaped echoes. That premise is rejected. There is no requirement to parse JSON labelled octet-stream for credential matching, and no per-spelling matching will be added. Finding 2 remains relevant because configured field rules must still apply regardless of content type.

Removal: `response-secrets`, `secret-scalar`, `reject-echo`, `check-json-echoes` and all `unsafe_response` paths have been removed from `broker/operations.lisp`. `filter-response` now takes only `(definition target headers body)`, strips private headers by name and applies configured field rules without inspecting credential values. Brokers retain credentials only for outbound injection. Tests and public documentation were updated accordingly, and `unsafe_response` is no longer a protocol error.

## 4. Scoped non-JSON responses lose upstream status (Medium, accepted limitation)

For a drop rule scoped to `/issue`, an upstream `503` with `Content-Type: text/plain` and body `Service Unavailable` produces `filter_failed` rather than the upstream status and body (`broker/operations.lisp:104-112`). This follows from requiring a JSON object or array whenever any matching rule is path-scoped (`DEFINITIONS.md:95-99`). It conflicts with the original requirement to preserve upstream status and unrelated data, including on errors (`.agent-docs/response-policy-audit.md:7`).

Intended-client impact:

- Luna and Trixd define `requireJson: true`, so they already reject every nonempty non-JSON response with `filter_failed`.
- Slurm defines `requireJson: false`. Its API client decodes JSON responses. Its old `denyPaths` concerned the token route, which previously rejected every response; ordinary non-token responses remain outside any path-scoped rule.

Decision: continue requiring JSON for nonempty responses on login and path-scoped routes. Keep the current `filter_failed` behavior for non-JSON responses there. `requireJson` keeps its existing true/false meaning for every other nonempty body. Passing non-JSON responses through was considered and rejected.

Disposition: accepted known limitation. Non-JSON responses on a login or path-scoped route lose the upstream status and body in exchange for fail-closed filtering; `DEFINITIONS.md:95-99` already documents the requirement. Intended clients are not expected to change: Luna and Trixd set `requireJson: true`, and Slurm's path-scoped rules cover the token route that previously rejected all responses.

## Dismissed claims

- `except` selectors are not broken. `validate-filter-rule` permits selector fields in `:except` (`broker/filter.lisp:65-91`), and a probe with `{"type":"boolean"}` was accepted.
- Suffix selectors matching `/token` against `/not-token` follow the documented literal suffix semantics.

## Limits

- The review itself did not change broker files. A follow-up change removed credential-value response checking as recorded under finding 3.
- Findings 1 and 2 were verified through direct broker functions, not through the full HTTPS daemon with a purpose-built normalizing or octet-stream upstream.
