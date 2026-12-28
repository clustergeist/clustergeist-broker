# Challenger review: client-defined response field filters

Reviewed commit: `ba7d7d7` (Scope response field rules by path instead of withholding whole replies).

This review checks the path-scoped shape and drop rules against the field-filter goal: apply the enrolled client definition to matching responses, preserve unrelated data and upstream status, and check known-secret echoes.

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

## 3. Escaped credential echoes on octet-stream JSON (Medium, clarification)

With stored secret `held-secret` and body `{"x":"held\u002dsecret"}` labelled `application/octet-stream`, `filter-response` returned the body unchanged with `filtered NIL`.

Simple explanation: a JSON reader turns `\u002d` back into `-`, so the client receives `held-secret`. The broker's raw byte search misses that spelling (`broker/operations.lisp:102-103`), and because the body is labelled octet-stream it skips JSON parsing and the decoded echo check (`broker/operations.lisp:104-109`).

A client drop rule for that field does not help while Finding 2 remains: the rule is not applied to an octet-stream body. Once Finding 2 parses such JSON, the existing echo check runs before drops and rejects a known credential even when a drop rule also matches. Without an applicable response rule, the automatic echo check is the only protection and it is bypassed by the mislabelled JSON.

This requires an upstream to mislabel JSON as `application/octet-stream` and encode a known secret with a JSON escape. Ordinary serializers for the intended Luna, Trixd and Slurm APIs emit `application/json` and do not normally escape hyphens, so this is a defense-in-depth limitation for profiles that do not otherwise parse responses.

Disposition: no separate fix required beyond Finding 2 for profiles with response rules. Record as a known limitation for unfiltered profiles if JSON detection remains content-type dependent.

## 4. Scoped non-JSON responses lose upstream status (Medium, proposed pass-through)

For a drop rule scoped to `/issue`, an upstream `503` with `Content-Type: text/plain` and body `Service Unavailable` produces `filter_failed` rather than the upstream status and body (`broker/operations.lisp:104-112`). This follows from requiring a JSON object or array whenever any matching rule is path-scoped (`DEFINITIONS.md:95-99`). It conflicts with the original requirement to preserve upstream status and unrelated data, including on errors (`.agent-docs/response-policy-audit.md:7`).

Intended-client impact:

- Luna and Trixd define `requireJson: true`, so they already reject every nonempty non-JSON response with `filter_failed`; removing the path-scoped JSON requirement does not change them.
- Slurm defines `requireJson: false`. Its API client decodes JSON responses. Its old `denyPaths` concerned the token route, which previously rejected every response; ordinary non-token responses remain outside any path-scoped rule.

Recommended simple behavior: a path match alone should not require JSON. Parse when `requireJson` is true or when the response is detected as JSON, apply the matching rules, and otherwise pass the non-JSON response through at its upstream status after the normal raw echo check. This removes the scoped-path JSON requirement and object/array gate rather than adding branches. Keep `filter_failed` for declared JSON that cannot be parsed, duplicate keys and explicit `requireJson` failures.

Disposition: proposed pass-through with known limitation that path-scoped field rules cannot inspect non-JSON bodies. Confirm before changing behavior and tests.

## Dismissed claims

- `except` selectors are not broken. `validate-filter-rule` permits selector fields in `:except` (`broker/filter.lisp:65-91`), and a probe with `{"type":"boolean"}` was accepted.
- Suffix selectors matching `/token` against `/not-token` follow the documented literal suffix semantics.

## Limits

- No files were changed by the review.
- Findings 1 and 2 were verified through direct broker functions, not through the full HTTPS daemon with a purpose-built normalizing or octet-stream upstream.
