# Simplification and definition-driven broker plan

This plan replaces the service-specific broker with an operator-installed profile definition model and moves client integration adapters out of this repository. Current code may be rewritten or deleted rather than extended. There is no compatibility layer for service-typed profiles or the old unlock ticket protocol.

The wire protocol in `PROTOCOL.md` and the `clustergeist-broker/client` interface stay unchanged. The broker still forwards client-built HTTP requests, attaches credentials for a profile, and returns the upstream result. API models, operation selection, request construction and response interpretation stay with client libraries.

## Goals and boundaries

- A client author writes the profile definition for the service and client library. The broker does not know Luna, trixd, Slurm, bearer tokens or any other API by name.
- The operator reviews and installs the definition during profile enrollment. The client process cannot supply or alter a definition at request time.
- The definition is bound to the profile and its age-encrypted credential. Changing it requires lock, remove and re-enroll.
- Client libraries own transport adapters and private-symbol integration. This repository owns the broker, the socket protocol, the standalone Lisp client and synthetic test fixtures.
- Ordinary upstream requests and responses pass through with only the changes required for authenticated transport. Filtering is explicit, definition-driven and fail-closed where configured.
- Mandatory broker protections cannot be disabled by a definition: peer UID checks, locked-by-default sessions, fixed origins, TLS verification, no redirects or ambient proxies, request framing checks, credential-header withholding, secret echo rejection and response-shape limits.

## 1. Profile definition format

A definition is a UTF-8 JSON object validated strictly at enrollment. Reject duplicate keys, unknown fields, unknown schema versions, invalid types and out-of-bound values. Store a canonical compact JSON form in the profile metadata. No regular expressions, scripts or runtime code are accepted.

Proposed schema version 1:

```json
{
  "version": 1,
  "label": "example",
  "credential": {
    "kind": "password-login",
    "path": "/api/v1/auth/token",
    "usernameField": "username",
    "passwordField": "password",
    "tokenField": "token",
    "expiry": "jwt"
  },
  "inject": [
    { "header": "Authorization", "value": "Bearer {secret}" }
  ],
  "response": {
    "denyPaths": [
      { "suffix": "/token" },
      { "contains": "/auth/node/" }
    ],
    "filter": {
      "requireJson": true,
      "shapes": [
        { "parents": ["config"], "names": ["secrets"], "expect": "object-or-null" }
      ],
      "drop": [
        { "names": ["token", "secret"] },
        { "nameContains": ["password"],
          "except": { "names": ["passwordset"], "valuesIn": [true, false, null] } },
        { "names": ["secrets"],
          "except": { "parents": ["config"], "type": "object" } },
        { "names": ["data", "value"], "ancestors": ["secrets"] }
      ]
    }
  }
}
```

### Credential acquisition

Only two kinds are needed for the current clients.

- `static`: the operator supplies the token as the secret. `expiry` is `jwt` or `none`. With `jwt`, read the unverified `exp` claim only to schedule expiry, as the Slurm and bearer cases do now.
- `password-login`: POST a JSON object to the fixed origin-relative `path` with `usernameField` set to the profile account and `passwordField` set to the secret. Read the top-level response string at `tokenField`. Version 1 requires `expiry: "jwt"` and retains the current renewal behavior: renew on expiry or API 401, never on 403, never extend the unlock deadline. A 401 or 403 from login is `auth_failed`; other failures are `unavailable`.

The login exchange is private to the broker and never returned to a client. The login path is validated as an origin-relative target and automatically added to the denied paths below. Credential renewal remains broker-side.

### Injection

`inject` is an ordered list of header injections. The only variables are `{secret}` and `{account}`. For static credentials `{secret}` is the supplied token; for password login it is the currently acquired token, including after renewal, never the password. Unknown placeholders and malformed braces are rejected. A rule must contain at least one variable, and the set must contain `{secret}` at least once. Rules containing `{secret}` define secret-bearing injected headers; account-only rules such as `X-SLURM-USER-NAME` do not.

- Inject header names must be valid HTTP tokens and must not target framing fields (`Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Expect`, `Trailer`, `TE`, `Upgrade`, proxy connection fields), `Range` or `Accept-Encoding`.
- Duplicate injection header targets are rejected. Validate raw credentials separately using the strict credential-value check. Validate each rendered header with a bounded HTTP field-value check that permits spaces (as in `Bearer {secret}`) but rejects controls and unsafe bytes.
- The broker rejects client-supplied request headers that collide with any injected header name, using the existing case-insensitive and underscore-to-hyphen normalization, in addition to the current reserved authentication, framing, `Range` and `Accept-Encoding` checks.
- Injection is headers only. Query-parameter and body injection are omitted from version 1 and rejected as unknown definition fields.

### Response policy

Mandatory checks remain in broker code:

- Remove credential-bearing response headers: generic credential names and fragments, the profile's injected header names, cookies, and credential parameters in `Location`, `Content-Location` and `Link`.
- Reject echoes in response header names/values, raw body bytes, decoded JSON strings and scalar coercions. The secret set includes the stored password or static token, the bare currently acquired token and rendered values of rules containing `{secret}`. Refresh it when credentials renew; include all relevant credentials for the response being inspected. Account-only values are not treated as secrets. These checks cannot detect arbitrary transformations of a secret.
- Preserve upstream statuses, denials, refused encodings, partial responses and transport failures as today. Keep response size and header limits.

Definition-driven response checks:

- `denyPaths` matches the percent-decoded, query-stripped, lowercased target path with `equals`, `suffix` or `contains`. Withhold responses of every status for a matching client request with `unsafe_response`; automatically include the login path. Definitions and operator review are a trust boundary: a missing issuance path or transformed unknown credential can still leak, so this is not a proof of secrecy.
- `filter` is absent or present. Without `filter`, no JSON fields are dropped, including the generic credential-field names dropped by the current broker. Client authors must explicitly supply those rules when needed; operators must review their omission. For mandatory echo inspection, strictly parse all nonempty declared or sniffed JSON bodies, rejecting malformed JSON and duplicate object keys even when no filter is configured. A failure returns `filter_failed`; clearly non-JSON content passes after raw echo checks. Empty responses contain no body to inspect and pass the body check.
- With `filter`, `requireJson: true` makes any nonempty response parse as strict JSON or fail with `filter_failed`. With `requireJson: false`, nonempty declared or sniffed JSON must parse strictly; clearly non-JSON content passes after echo checks.
- Keep the filter language to `shapes` and `drop` rules. Rules only validate or remove fields, never add or rewrite content. Normalize object keys and selector names to lowercase alphanumeric as `field-name` does now. A selector is a conjunction of its supplied conditions: `names` and `nameContains` each match any item in their respective lists; `parents` is a nonempty nearest-first ancestor prefix, with `null` as a single-position wildcard that cannot match a missing ancestor; `ancestors` requires every listed name somewhere in the chain; `type` and `typeNot` test exact JSON types; and `valuesIn` tests strict JSON scalar equality without coercion. When recursing into a retained field, prepend its normalized name to the ancestor chain regardless of its value type; arrays are transparent and walked element by element with that chain. Top-level shape and drop selectors must include `names` or `nameContains`; an `except` may use other conditions. Reject empty normalized names, duplicates, unknown fields or types, contradictory or malformed selectors and bound their depth and size.
- Each drop rule may contain one non-nesting `except` selector. It exempts the field from that rule only, never from another matching drop. Put a boolean `passwordset` exception on the broad `password` fragment rule itself; any independent matching drop still applies. An object envelope can similarly be exempted from its own name drop while its children are still walked. There is no general keep or descend override. Check each intended exception against all overlapping rules in client conformance tests.
- On each encountered field, first evaluate every matching shape check; failure is `filter_failed`. Then remove the field if any drop rule matches without its own matching exception, set `filtered`, and do not traverse the removed subtree. Otherwise recursively walk objects and arrays. Shape kinds are exactly `object-or-null`, `record-array-or-null` (array of objects or null), and `object-of-record-arrays-or-null` (object with values of the preceding shape, or null). A non-object never receives an object-envelope exception. Check wrong types and overlapping drops explicitly.
- There is no path-scoped filter language in version 1. Definitions apply their rules to the entire profile. Where the current broker applies stricter Luna rules to trixd's `/luna/` paths, a trixd definition must apply those stricter rules across the profile if it needs the same protection; this can over-filter other paths. Separate profiles alone do not prevent a client from requesting that path through the less-protective profile. Add path scoping only if client evidence justifies its complexity.
- Removing a header or dropping a field sets `filtered` true as today. When the body is re-encoded, remove `Digest`, `Content-Digest`, `Repr-Digest` and `Content-MD5` from returned headers. Clients continue to treat a filtered document as partial.

Bound the definition file to 16 KiB, injection rules to 16, deny-path rules to 32, filter rules to 128 total, and string lengths to small fixed limits except the login path/target limits. Choose a record limit and enrollment limits together with the 65,536-byte control metadata cap: validate the actual serialized unlock frame including record, wrapper and JSON escaping before accepting enrollment. Account for encrypted and plaintext record limits separately. Reject oversize inputs with a clear error, and test maximum accepted and first rejected definitions through enrollment and unlock, including worst-case escaping. These bounds are constants in the definition validator, not client inputs.

## 2. Storage and enrollment

- Remove the `service` profile field and `check-service`. Profile metadata contains `name`, `origin`, `account`, optional `ca` and `ca-sha256`, canonical `definition` text, optional `definition-sha256` (or the digest of the canonical definition), and no other fields. The definition's `label` is display-only.
- `clustergeist-brokerctl add NAME --definition FILE` replaces `add SERVICE NAME`. Require a root-owned, non-writable regular definition file validated through the trusted-path helpers, read before prompting. Validate and compile the definition first, display the target summary (name, label, origin, account, CA, credential kind, login path if any, injection header names and whether each uses the secret, denied paths and filter rule count), then prompt for the secret with `Password:` for `password-login` or `Token:` for `static`.
- Embed the canonical definition and its digest in the profile metadata and the age-encrypted record, alongside the existing binding fields. Extend `check-fields`, `profile-metadata`, `bind-secret`, `stored-metadata :verify` and `check-record` so a swapped, edited or mismatched definition is rejected before login, and so the service revalidates/compiles the definition at unlock. The unencrypted metadata remains sufficient for `status`, which shows the label and credential kind and lock state.
- Keep atomic directory publication, age encryption over private pipes, root-only storage, registry flock, trusted-path checks and CA digest binding. There is no migration or compatibility requirement for pre-release service-typed profiles; they may be discarded and recreated.

## 3. Session lifecycle and one-shot unlock authorization

Use a restart-unique daemon epoch plus a monotonically increasing daemon-wide operation sequence. An authorization identifies the epoch, sequence and profile, so it cannot collide across restart, deletion or re-enrollment. Retain only bounded, expiring pending and in-flight state, rather than unbounded per-profile tombstones.

- `prepare` atomically drops the current session, invalidates earlier pending and in-flight operations for the profile, and issues a fresh, bounded-lifetime one-shot authorization. Enforce a capacity limit and sweep expired unclaimed entries. The control protocol may change; the public request wire protocol does not.
- `unlock` atomically verifies and claims that authorization before login. A duplicate, expired, failed or already claimed authorization cannot be reused; a failure requires a new `prepare`. Run login outside the registry mutex. Keep the claimed operation's identity and cancellation state until it finishes, check it before and during blocking transfers and atomically recheck it immediately before session installation. An invalidated operation discards its result.
- `lock NAME` and `remove` invalidate pending and in-flight operations for the name as well as dropping its session. `lock --all` invalidates every issued authorization and in-flight operation, including profiles with no session, and drops all sessions. `prepare` invalidates earlier operations for its profile. Serialize invalidation and installation under the registry mutex; specify the registry flock ordering around remove and re-enrollment so a late result cannot install against a new profile.
- Store the operation identity on each session. `active-session` and in-flight checks require the current session object and matching identity. Renewal and late 401 handling retain their current identity checks and drop the session on definitive `auth_failed`.
- Bound all pending, claimed and cancelled-operation bookkeeping, including abandoned prompts and stalled logins. Sweeps may remove expired unclaimed authorizations; retain a claimed operation until completion or enforce a bounded cancellation/transfer deadline. Never reuse an identifier after cleanup.

## 4. Remove client integrations

Delete `integrations/`, `clustergeist-integrations.asd` and all integration ASDF systems and tests from this repository. Remove integration references from `README.org` and add a note that each client library owns its transport adapter and definition file. Keep `clustergeist-broker/client` (`broker/core.lisp`, `broker/json.lisp`, `broker/wire.lisp`), the synthetic HTTPS fixture and broker tests here. The client libraries in their own repositories will provide Luna, trixd, Slurm and any later adapters and profile definitions. This removes private-symbol dependencies and compatibility testing for client internals from this repository's build and test cycle.

## 5. Code changes and deletions

- New `broker/definition.lisp`: strict JSON parse/validation, canonical serialization and digest helpers, compiled definition structs, credential metadata, injection header compilation, deny-path matching and the fixed filter walker. Load before `auth`, `operations`, `storage` in `clustergeist-broker.asd`.
- Rewrite `broker/auth.lisp`: remove the service `cond`; authenticate from the compiled credential kind (`static` or `password-login`). Login request construction and token extraction use definition fields. Keep `jwt-expiry`, auth-header validation and current status handling.
- Rewrite `broker/operations.lisp`: delete `luna-private-p`, `check-luna-container`, the Luna/trixd path sniffing and the built-in credential-field document dropping. Keep generic header hygiene, echo detection, JSON detection, inspection-path normalization and body/header limits. Apply the compiled deny-path and filter policy. Check the bare stored and acquired credentials as well as secret-bearing rendered injection values.
- Update `broker/instance.lisp`: implement bounded one-shot operation state, restart epoch, monotonic operation IDs and session definition/identity fields; derive renewability from credential kind, and keep capacity, renewal coordination, expiry and sweep behavior.
- Update `broker/control.lisp`: one-shot prepare/unlock and invalidation, validate/compile definitions in `check-record`.
- Update `broker/storage.lisp`: remove service validation, validate definitions, store/bind definition text and digest, enforce coherent record and control-frame limits.
- Update `broker/console.lisp`: new `add` syntax, definition summary, label/credential-kind status, generic prompt labels, remove service lists.
- Update `broker/server.lisp`: pass compiled injection header names into request validation, use the session definition for response filtering, keep log fields profile-based.
- Keep `broker/transport.lisp`, `broker/wire.lisp`, `broker/linux.lisp`, `broker/daemon.lisp` and `broker/main.lisp` substantially intact. `broker/daemon.lisp` only loses pending-related assumptions if any; `broker/json.lisp` needs canonical key ordering if canonical serialization is implemented there.
- Update `clustergeist-broker.asd` to add the definition component and remove integration systems; remove `clustergeist-integrations.asd`; update `README.org`, `DEPLOYMENT.org` and `PROTOCOL.md` references. Add a definition schema reference and generic example to the README or a small `DEFINITIONS` document. Do not include service-specific definitions in broker source or tests.

Prefer replacing these modules wholesale where the model changes. Do not retain service-name branches, old filter helpers, old ticket protocol aliases or dual metadata formats as fallback.

## 6. Tests and verification

- Before deleting integration coverage, produce and review actual client-owned definitions for the currently supported services, with conformance fixtures derived from the present generic and service-specific filtering behavior. Exercise path interactions, generic credential names, special containers, conditional fields, arrays and wrong shapes; document intentional stricter filtering and remaining differences. Keep service-specific policy and fixtures with client libraries, not broker code. Synthetic broker fixtures test the generic language.
- Add unit tests for definition parsing: duplicate keys, unknown fields, wrong versions, malformed placeholders, missing `{secret}`, forbidden injection targets, duplicate headers, header collisions, bounds, canonical form and digest stability.
- Update auth tests: static with JWT and opaque tokens, password login field names and token extraction, expiry scheduling, 401 renewal, 403 non-renewal, failed login leaving the profile locked.
- Update session tests: stale prompts across daemon restart and a fresh prepare; simultaneous duplicate unlocks; replay after login failure, authorization expiry and session expiry; prepare, lock, lock-all without sessions and remove cancelling in-flight unlocks; remove/re-enroll ABA; late login installation; bounded state and cleanup; renewal and late 401 checks.
- Update console, storage and systemd fixture tests: `add NAME --definition FILE`, summary output, invalid or unsafe definition file, metadata/record binding mismatches, definition swap rejection, status labels, serialized control-frame limits and worst-case escaping.
- Add response tests: byte-for-byte ordinary pass-through, unfiltered JSON field preservation, selectors and shape rules including overlapping drops, `passwordset` values against every matching rule, per-rule exceptions, scalar-at-envelope, exact and missing-ancestor wildcard cases, nested arrays and mixed-element containers; malformed and duplicate-key declared/sniffed JSON without a filter; filtered flag behavior; header stripping including configured injection names; bare acquired-token and password echoes including JSON escapes and after renewal; account-only header not treated as secret; all-status deny-path failures; and filtered-body digest-header removal.
- Run `make test`, `make check` and the disposable systemd/package checks. Grep broker source for service names and remove remaining service-specific logic from code.

## 7. Suggested order

1. Develop and validate client-owned definitions and conformance fixtures against the existing policies, then remove the integration package and update repository documentation and ASDF files.
2. Implement restart-unique, one-shot unlock authorization and update session/control tests.
3. Add `broker/definition.lisp` with focused unit tests, keeping the broker unchanged until the module is stable.
4. Rewrite auth, operations, storage, console, instance and server around compiled definitions; remove old service and pending code paths as they become unused.
5. Update the daemon fixture, systemd/package tests and all documentation; run the full check set and audit the tree for service names and dead helpers.

Existing pre-release profiles may be discarded and recreated with definitions supplied by the matching client libraries. The request wire protocol and client library API remain compatible; client libraries move or keep their own integration adapters independently.
