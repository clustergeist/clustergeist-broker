# Broker simplification plan

## Scope and decisions

Keep credential injection, password login and session-token reauthentication. The operator supplies stored credentials and handles credential rotation; the agent does not supply the username or password for broker authentication. The username is public, so its existing plaintext profile metadata is acceptable. Keep timed unlocks and session management for unattended work.

Replace the custom agent-facing protocol with HTTP. The existing Unix socket and peer-UID authorization are the baseline; whether to use TCP/IP instead remains open. Keep HTTPS to the upstream service. Prefer established HTTP implementations where they meet the transport and security requirements.

Make response filtering client-author-configured. Authors are responsible for identifying sensitive fields, headers, endpoints and body formats. Remove broad secret-name and header-name heuristics rather than treating them as an inventory of secrets.

## Work

1. Inventory the current profile schema, request and response handling, authentication, and protocol consumers. Identify behavior and documentation that the changes affect. Inventory Luna 2 response secrets and endpoints before using it as a complete example; the confirmed examples below are not exhaustive.
2. Replace the current elaborate JSON drop language with a small author-configured path language. Support exact field names and a single-level collection wildcard so a rule can address each record in a map or array. Remove superseded predicate, substring, exception and shape machinery where it is no longer needed. Review whether endpoint scoping is needed before finalizing the schema. Preserve protection for tokens issued by the password-login route under the resulting policy.
3. Replace hardcoded response-header secrecy heuristics with an explicit author-configured list. Treat header names case-insensitively. Keep protocol-required handling separate, including correcting framing and representation metadata when a body changes. Document that authors must account for secrets in headers and other response formats.
4. Implement the agreed fail-closed response policy. Authors explicitly identify responses that require JSON and those that may use other formats. For covered nonempty responses, strictly parse the entire body before returning it; reject malformed JSON, duplicate keys, unsupported encodings and limit violations. Apply this to all upstream statuses. Missing paths are allowed, and empty bodies need no parsing. On failure return a broker-generated error without the upstream body, and log the reason without logging the body. Document that missing paths cannot detect a secret moved by a schema change.
5. Evaluate established HTTP server and client implementations for the chosen transport, authorization, framing, limits, timeouts, deployment and licensing. Select a design only after a small interoperability and security feasibility check. Define profile selection, broker errors and the filtered-response signal without allowing upstream headers to impersonate broker metadata. Replace the custom protocol and update its callers and documentation together.
6. Update profile examples, operator and client documentation, and migration instructions to reflect the selected schema and HTTP contract. Add focused tests for path traversal, absent and malformed inputs, headers, policy failures, authentication, client authorization and HTTP framing. Exercise a real HTTP client and verify the full relevant test suite.

## Luna 2 examples

A minimal selector design could express a top-level authentication `token` and `config.bmcsetup.<record-name>.password` as `["token"]` and `["config", "bmcsetup", null, "password"]`, with `null` visiting one collection level. `password_set` is a nonsecret boolean and should not be removed merely because of its name. These examples are not a complete Luna policy: inspect all relevant routes, including the TPM token route, before producing one.

## Open decisions

- Exact selector syntax and how authors identify responses that require JSON, including whether per-endpoint policy is required.
- Agent-facing transport and authorization: retain Unix sockets and peer UID checks, or use TCP/IP with an appropriate replacement authorization boundary.
- HTTP library and integration approach, profile selection, broker error representation, and filtered-response signal.
- Migration and compatibility details for existing definitions and protocol consumers.

## Revisit later

Review the complexity of password-login renewal and timed unlock/session coordination if practical use exposes problems. Keep the current behavior for now.
