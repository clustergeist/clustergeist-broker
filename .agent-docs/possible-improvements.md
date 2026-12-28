# Broker simplification plan

## Scope and decisions

Keep credential injection, password login and session-token reauthentication. The operator supplies stored credentials and handles credential rotation; the agent does not supply the username or password for broker authentication. The username is public, so its existing plaintext profile metadata is acceptable. Keep timed unlocks and session management for unattended work.

Replace the custom agent-facing protocol with HTTP over the existing Unix socket. Keep peer-UID authorization and HTTPS to the upstream service. Prefer established HTTP implementations where they meet the socket and security requirements.

Make response filtering client-author-configured. Authors are responsible for identifying sensitive fields, headers, endpoints and body formats. Remove broad secret-name and header-name heuristics rather than treating them as an inventory of secrets.

## Work

1. Inventory the current profile schema, request and response handling, authentication, and protocol consumers. Identify behavior and documentation that the changes affect. Inventory Luna 2 response secrets and endpoints before using it as a complete example; the confirmed examples below are not exhaustive.
2. Replace the current elaborate JSON drop language with a small author-configured path language. Support exact field names and a single-level collection wildcard so a rule can address each record in a map or array. Remove superseded predicate, substring, exception and shape machinery where it is no longer needed. Review whether endpoint scoping is needed before finalizing the schema. Preserve protection for tokens issued by the password-login route under the resulting policy.
3. Replace hardcoded response-header secrecy heuristics with an explicit author-configured list. Treat header names case-insensitively. Keep protocol-required handling separate, including correcting framing and representation metadata when a body changes. Document that authors must account for secrets in headers and other response formats.
4. Select and implement the failure policy for filtered responses. Define behavior for malformed JSON, unexpected content types, absent paths, duplicate keys, empty bodies, resource limits and error responses. Do not silently bypass a configured policy on a filtering failure. The precise policy is an open decision below.
5. Evaluate established HTTP server and client implementations for Unix-socket support, peer credentials, framing, limits, timeouts, deployment and licensing. Select a design only after a small interoperability and security feasibility check. Define profile selection, broker errors and the filtered-response signal without allowing upstream headers to impersonate broker metadata. Replace the custom protocol and update its callers and documentation together.
6. Update profile examples, operator and client documentation, and migration instructions to reflect the selected schema and HTTP contract. Add focused tests for path traversal, absent and malformed inputs, headers, policy failures, authentication, peer authorization and HTTP framing. Exercise a real Unix-socket client and verify the full relevant test suite.

## Luna 2 examples

A minimal selector design could express a top-level authentication `token` and `config.bmcsetup.<record-name>.password` as `["token"]` and `["config", "bmcsetup", null, "password"]`, with `null` visiting one collection level. `password_set` is a nonsecret boolean and should not be removed merely because of its name. These examples are not a complete Luna policy: inspect all relevant routes, including the TPM token route, before producing one.

## Open decisions

- Exact response failure policy, including when JSON is required and how to handle absent paths and unexpected response shapes.
- Exact selector syntax and whether per-endpoint policy is required.
- HTTP library and integration approach, profile selection, broker error representation, and filtered-response signal.
- Migration and compatibility details for existing definitions and protocol consumers.

## Revisit later

Review the complexity of password-login renewal and timed unlock/session coordination if practical use exposes problems. Keep the current behavior for now.
