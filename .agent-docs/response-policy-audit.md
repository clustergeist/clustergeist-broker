# Path-scoped response filtering and broker audit

Baseline: `c956960`. Status: planning. One confirmed defect. The wider audit is open.

## 01. A path match discards the entire response

**Required:** For a matching request, apply the field rules in the client's trusted, enrolled definition. Return the upstream status and the sanitized body. Preserve unrelated fields, including on errors. A path match alone is not grounds to reject the response.

**Observed:** `broker/operations.lisp:70-96` combines the login path and `denyPaths` into one boolean and raises `unsafe_response` before reading `definition-filter`. The existing filter is profile-wide. Simply deleting the early return would leave definitions that specify only a path with no field protection.

**Why verification missed it:** `.agent-docs/simplification-plan.md:88` specified blanket rejection. `DEFINITIONS.md:67-73`, `tests/auth.lisp:106-107` and `tests/broker-daemon.lisp:116` repeat that choice. The daemon test checks field removal on a different path. None of these independently establishes the intended result for a matching path.

### Acceptance case first

- [ ] Use a synthetic upstream returning the same JSON on two routes. On `/issue`, configure a drop for `result.token`. Given `{"result":{"token":"new","id":7},"owner":"sam"}`, expect `{"result":{"id":7},"owner":"sam"}` with `filtered=true`. Check the actual status for both 200 and 403. Assert the exact retained data as well as absence of the removed value.
- [ ] On the other route, retain the synthetic field unless a profile-wide rule applies. Repeat with a second profile that selects a different field. Keep the request and upstream bytes identical so only the trusted definition explains the difference.
- [ ] Reproduce the current failure through the daemon before changing dispatch. Verify the upstream receives the original target once.

### Design decisions before implementation

- [ ] Compare representative client definitions with the required output. Specify how a path binds to existing `shapes` and `drop` selectors. Prefer one selector language and one traversal. Keep policy out of individual wire requests.
- [ ] Specify composition for global rules and multiple path matches. Proposed: enforce all applicable shapes before drops, combine drops, and scope exceptions to their own rule. Check nested arrays, overlapping rules and retained siblings.
- [ ] Decide how to handle existing path-only definitions and implicit login matching. Require explicit review of credential issuance routes before enabling selective disclosure. Reject ambiguous configurations at validation rather than silently passing unfiltered data. Account for stored definitions and enrollment identity.
- [ ] Define safe outcomes for missing expected fields, unexpected shapes, empty bodies, malformed or duplicate-key JSON and non-JSON replies. Distinguish a legitimate error without a token from an unrecognized credential-bearing layout. Fail closed when safe filtering cannot be established.
- [ ] Trace known-secret checks on raw bytes, decoded keys and values, and headers. Decide what happens if an echo occurs solely in a dropped field. Verify no retained output exposes credentials. Treat internal login exchanges separately from client requests to the same URL.

### Implementation and verification

- [ ] Validate and bound policy in `broker/definition.lisp`. Resolve matching rules in `broker/operations.lisp` and reuse `broker/filter.lisp`. Test exact, suffix and contains matching, query strings, encoding, case and trailing slashes.
- [ ] Verify status, headers, body and `filtered` together through `broker/server.lisp`. Check stale length and digest metadata after rewriting, and unchanged bytes when no edit is needed. Exercise redirects and server errors as well as the acceptance cases.
- [ ] Replace assertions that encode blanket rejection. Keep independent failure cases for unsafe output. Update operator and client examples, document migration, and run the Lisp suites, HTTPS daemon integration and packaging checks.

## Full audit: where else does the broker override the definition?

For each area, derive an expected outcome from a user requirement or concrete client use case **before** consulting tests. Trace the definition from validation through storage to the observable result. Classify each hardcoded decision as a required broker invariant, a service policy, or an unresolved assumption. Record contradictory requirements for review instead of treating the current plan, implementation and tests as three independent votes.

- [ ] **Definition and enrollment:** accepted but unused fields, defaults, normalization, validation limits, stored identity, reload and replacement.
- [ ] **Authentication and sessions:** template expansion, login extraction, refresh, retry and replay, profile isolation, lock, expiry and removal.
- [ ] **Request forwarding:** method, target, query, headers, body, transport restrictions, redirects and upstream error mapping.
- [ ] **Response handling:** path selection, header suppression, echo detection, JSON recognition, shape validation, drops, exceptions, status and partial-response signaling.
- [ ] **Boundaries and lifecycle:** client versus control sockets, wire framing, CLI behavior, filesystem permissions, service startup, reboot and uninstall.
- [ ] **Contract coverage:** compare published examples and representative client expectations against daemon behavior. Look for tests that check only rejection or absence, without checking what must survive.

For each finding record: requirement and source, minimal input, expected and actual output, code and test references, impact, proposed correction, and verification status. Mark unverified areas explicitly. Close the audit only after every area has evidence and every confirmed deviation has a fix or an explicit disposition.
