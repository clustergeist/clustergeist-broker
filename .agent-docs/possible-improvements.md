# Broker simplification plan

## Scope and decisions

Keep credential injection, password login and session-token reauthentication. The operator supplies stored credentials and handles credential rotation; the agent does not supply the username or password for broker authentication. The username is public, so its existing plaintext profile metadata is acceptable. Keep timed unlocks and session management for unattended work.

Keep the custom agent-facing protocol over the Unix socket and peer-UID authorization. Keep HTTPS to the upstream service.

Make response filtering client-author-configured. Authors are responsible for identifying sensitive fields, headers, endpoints and body formats. Remove broad secret-name and header-name heuristics rather than treating them as an inventory of secrets.

## Work

1. Inventory the current profile schema, request and response handling, authentication, and protocol consumers. Identify behavior and documentation that the changes affect. Inventory Luna 2 response secrets and endpoints before using it as a complete example; the confirmed examples below are not exhaustive.
2. Replace the current elaborate JSON drop language with a small author-configured path language. Support exact field names and a single-level collection wildcard so a rule can address each record in a map or array. Remove superseded predicate, substring, exception and shape machinery where it is no longer needed. Review whether endpoint scoping is needed before finalizing the schema. Preserve protection for tokens issued by the password-login route under the resulting policy.
3. Replace hardcoded response-header secrecy heuristics with an explicit author-configured list. Treat header names case-insensitively. Keep protocol-required handling separate, including correcting framing and representation metadata when a body changes. Document that authors must account for secrets in headers and other response formats.
4. Implement the agreed fail-closed response policy. Authors explicitly identify responses that require JSON and those that may use other formats. For covered nonempty responses, strictly parse the entire body before returning it; reject malformed JSON, duplicate keys, unsupported encodings and limit violations. Apply this to all upstream statuses. Missing paths are allowed, and empty bodies need no parsing. On failure return a broker-generated error without the upstream body, and log the reason without logging the body. Document that missing paths cannot detect a secret moved by a schema change.
5. Update profile examples, operator and client documentation, and migration instructions for the new schema. Add focused tests for path traversal, absent and malformed inputs, headers, policy failures and authentication. Verify the full relevant test suite.

## Luna 2 examples

A top-level authentication `token` and `config.bmcsetup.<record-name>.password` are addressed by `["token"]` and `["config", "bmcsetup", null, "password"]`. The TPM endpoint also returns a top-level token, and debug error messages can include a password. These are not a complete Luna policy; inspect all relevant endpoints and response formats.

## Schema and migration

Version 2 uses exact JSON field path arrays with `null` visiting one collection level, explicit case-insensitive response-header drops, and profile-wide or exact-path JSON coverage. Authors must cover aliases and rewrites understood by their upstream. Version 1 profiles must be reviewed and re-enrolled; the socket protocol is unchanged.

## Revisit later

Review the complexity of password-login renewal and timed unlock/session coordination if practical use exposes problems. Revisit HTTP over Unix sockets if the custom client protocol causes problems.
