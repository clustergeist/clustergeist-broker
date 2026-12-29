# Profile definitions, version 2

As a client author, supply a UTF-8 JSON file alongside your adapter. As an
operator, review the login destination, injection headers, credential issuance
paths and body rules before [enrollment](DEPLOYMENT.org). The definition is
public configuration. Supply the actual account and credential at the prompt.

For example, send an opaque token in a header and redact values at two exact
JSON field paths in covered responses:

```json
{
  "version": 2,
  "label": "example",
  "credential": {"kind": "static", "expiry": "none"},
  "inject": [{"header": "Authorization", "value": "Bearer {secret}"}],
  "response": {
    "dropHeaders": ["Set-Cookie"],
    "filter": {
      "requireJson": true,
      "drop": [["private_key"], ["result", "token"]]
    }
  }
}
```

Supply `version: 2`, `label` (1–64 printable ASCII characters), `credential` and
`inject`. Version 1 definitions are rejected. For static credentials, `response` is optional. Use unique keys and
only the fields described here. Both the file and its compact, sorted
representation must fit in 16 KiB.
Enrollment binds that representation and its SHA-256 digest to the encrypted
record. To change policy, lock, remove and enroll the profile again.

## Credentials

For a static token, use `expiry: "none"` or `"jwt"`. With `jwt`, supply a
JWT with a future integer `exp` claim. The broker reads the unverified expiry
for scheduling only. The upstream server authenticates the token.

For password login, replace the credential object with one like this:

```json
{
  "kind": "password-login", "expiry": "jwt", "path": "/session",
  "usernameField": "user", "passwordField": "password", "tokenField": "access"
}
```

For password login, cover the login path with `requireJson` or
`requireJsonPrefixes` and include the exact top-level selector `["access"]` in
`response.filter.drop`. The broker's own login is private. A client request to
that route gets the filtered reply.

Use an origin-relative request target (up to 8192 characters) and top-level
JSON field names (1–128 printable ASCII characters). Use distinct username
and password fields. The broker posts those two fields as JSON and requires
HTTP 200 or 201 with a fresh JWT string in `tokenField`. Login 401 and 403
mean authentication failed. API 401 or token expiry triggers renewal on the
next call, without replaying the request or extending the unlock deadline.

Supply 1–16 ordered `inject` rules with `header` (HTTP token, up to 128
characters) and `value` (up to 512 printable ASCII characters). Use `{account}`
or `{secret}` in each rule and `{secret}` at least once overall. The latter
means the static or acquired token. Braces are reserved for these placeholders.
Header names must be distinct ignoring case and treating `_` as `-`. Framing
headers, `Range` and `Accept-Encoding` are reserved. See [protocol](PROTOCOL.md)
for request restrictions. Tokens use visible ASCII without spaces. Rendered
values can contain spaces and are limited to 32768 characters each and 64 KiB
of injection headers in total.

## Response policy

Configure `response.dropHeaders` with exact header names to remove from upstream
responses. Names match case-insensitively; `_` does not fold to `-`, so spell each
form the upstream sends. `dropHeaders` applies to bodies the broker leaves
unchanged. The broker itself removes `Content-Length` and representation
validators only when it rewrites a body. Review every response header that may
contain sensitive data. The broker does not infer sensitive headers from their
names. Use at most 128 HTTP token names of up to 128 characters each. Omit
`dropHeaders` to leave response headers unchanged.

Use `response.filter` for JSON field filtering. `requireJson` chooses which
request paths require JSON for nonempty responses:

- `true` covers every path.
- `false` covers no paths and requires an empty `drop` list.
- An array of exact paths covers those paths.

The path array contains 1–128 origin-relative paths without queries, each at
most 512 characters. Omit `response` or `filter` when no field filtering is
needed. Both `requireJson` and `drop` are required when `filter` is present.

Optionally add `requireJsonPrefixes` alongside an exact-path array. It contains
1–128 literal absolute paths, each at most 512 characters, without queries.
The root `/` and duplicate normalized prefixes are rejected. A prefix covers
itself and descendants at segment boundaries: `/api/secrets` covers
`/api/secrets/node` but not `/api/secrets-extra`. Coverage is the union of exact
paths and prefixes, with the same `drop` rules for both.

With prefixes, configured exact paths, prefixes and the path component of a
password-login target must contain only ASCII unreserved characters and `/`.
Percent escapes, repeated slashes, backslashes, semicolons and `.` or `..`
segments are rejected. One trailing slash is permitted and ignored for matching.
Matching ignores case and the request query. The broker applies this strict
path grammar to every client request under the profile before authentication
or forwarding. It forwards the original query and target unchanged. Login
targets retain their existing query rules.

Without prefixes, exact-path matching retains its existing behavior: it ignores
the query, decodes percent escapes once, ignores case and trims trailing slashes.

Scoped coverage does not account for upstream aliases, proxy rewrites or
routing based on query, method or headers. Inventory client targets and all
reachable routes, including login aliases and plugin and error responses, and
verify normalization and routing throughout the proxy and upstream chain.
The strict grammar rejects otherwise valid encoded names and unusual targets.
Uncovered routes bypass field filtering, so this policy does not establish
complete secret isolation. Use `requireJson: true` where all responses can be
required to be JSON.

The policy applies at every HTTP status, including errors. On covered paths,
nonempty bodies must parse as JSON with unique object keys. Empty bodies pass
without parsing. On an inspection failure the broker returns `filter_failed`
without the upstream body. Bodies on uncovered paths pass without field
filtering, even if they contain JSON. Choose coverage for every route that may
return secrets, including alternate routes and error responses.

For a covered nonempty body, `Content-Type` may be absent or appear once with
a `type/subtype` made of HTTP tokens and no parameters, or with only `charset=utf-8`
(quoted or unquoted, case-insensitive). Malformed or duplicate headers and
other or additional parameters cause `filter_failed`. Empty bodies skip this
check.

`drop` is an array of up to 128 paths, each with 1–32 components. Each path
contains exact, case-sensitive JSON object keys from the root to the field whose
value is redacted. String components may contain up to 128 UTF-8 bytes. A `null`
component visits each value of one object or array; it cannot be final. Missing
paths and mismatched container types are ignored.

Each matched field is retained with its entire value replaced by the JSON string
`"[REDACTED BY CLUSTERGEIST BROKER]"`, regardless of its original type. The
marker could also occur in upstream data, so use the `filtered` flag to detect
broker filtering. All body bytes outside replaced values are preserved.

For example, `["config", "bmcsetup", null, "password"]` redacts the `password`
value in each record under `config.bmcsetup`, and `["token"]` redacts a top-level
`token` value. These illustrate Luna 2 fields, not a complete Luna secret inventory.
For example, Luna's TPM endpoint also returns a token, and debug errors can
include a password in a `message` field. Review all reachable endpoints and
response formats before using a policy.

The broker does not compare response values with credentials. A true `filtered`
flag means a configured header was removed or a field value was redacted. Treat
the reply as partial. A false flag does not guarantee that it contains no secrets.
