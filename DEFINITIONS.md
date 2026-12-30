# Profile definitions, version 3

As a client author, supply a UTF-8 JSON file alongside your adapter. As an
operator, review the login destination, injection headers, credential issuance
paths and body rules before [enrollment](DEPLOYMENT.org). The definition is
public configuration. Supply the actual account and credential at the prompt.

For example, send an opaque token in a header and redact values at two JSON
field paths in every response:

```json
{
  "version": 3,
  "label": "example",
  "credential": {"kind": "static", "expiry": "none"},
  "inject": [{"header": "Authorization", "value": "Bearer {secret}"}],
  "response": {
    "dropHeaders": ["Set-Cookie"],
    "redactJson": [["private_key"], ["result", "token"]]
  }
}
```

Supply `version: 3`, `label` (1–64 printable ASCII characters), `credential` and
`inject`. Older definitions are rejected and must be re-enrolled. For static credentials, `response` is optional. Use unique keys and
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

For password login, include the exact top-level selector `["access"]` in
`response.issuedTokens`. The broker's own login is private. A client request to
that route receives a filtered reply.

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

Response rules apply to every final reply, independent of request path or HTTP
status. Omitted lists default to empty. For example:

```json
{
  "redactJson": [["nodes", null, "password"]],
  "issuedTokens": [["token"], ["session", "access_token"]],
  "redactHeaders": ["X-Issued-Key"],
  "dropHeaders": ["Set-Cookie"],
  "editPlainText": true,
  "redactLines": [
    {"prefix": "BOOT_PASSWORD="},
    {"in": ["jobs", null, "script"], "prefix": "export JOB_TOKEN="}
  ]
}
```

`redactJson`, `issuedTokens` and `redactLines.in` use the same selectors from
the JSON root. A string matches a case-sensitive decoded object name, a
nonnegative integer matches a zero-based array index, and `null` matches one
object member or array element, including at the last step. `[]` selects a
root scalar. Missing paths are ignored. Lists contain at most 128 entries,
selectors at most 32 steps, and names and line prefixes at most 128 UTF-8 bytes.
The entire supplied and canonical definition must each fit in 16 KiB.

`redactJson` replaces selected strings, numbers and booleans with the marker
`__REDACTED_BY_CLUSTERGEIST_BROKER__`. It preserves JSON null and masks the
non-null scalar leaves of selected containers, preserving their structure.
Select a leaf to retain its public siblings. `issuedTokens` applies the same
masking and also compares selected nonempty strings with other values throughout
that reply. Use it for newly issued credentials, including the password-login
token. A `redactJson` selection alone does not add values to comparison.

`redactHeaders` replaces each matching header value with the marker.
`dropHeaders` removes each matching occurrence instead. Header names match
case-insensitively. Conflicting rules and marker substitution into transport
metadata are rejected.

`redactLines` identifies literal, case-sensitive line prefixes at column zero.
Without `in`, matching lines in valid non-JSON UTF-8 text are editable even if
mislabeled. Invalid UTF-8 is opaque: the broker inspects it for known values, but
cannot use line rules to cover unknown values. With `in`, only selected decoded
JSON strings are scanned. Append
`null` to select elements of an array of scripts. The nonempty remainder up to
LF, CRLF or end of input is masked; prefix and terminator are retained. A lone
CR is data. Prefixes must be nonempty and single-line. For variable syntax,
select the entire script with `redactJson` instead.

`editPlainText` defaults to `false`. Set it to `true` only when `text/plain`
responses are unframed text safe for inline edits, not checksummed or
length-prefixed records. Otherwise known-value matches outside explicitly
editable line fields cause `filter_failed`.

The broker also compares response values with the unlocked profile credential,
all named body secrets, the token used for the call, and strings selected by
`issuedTokens` in the current reply. It detects literal and one level of URL
percent encoding, including form-style spaces. JSON keys, header names and
transport metadata are not searched as values. Other encodings, nested formats,
unknown values outside selected fields, and upstream logs need separate
coverage. The comparison can reveal whether a guessed value matched: use
high-entropy credentials and restrict access to unlocked profiles.

The broker inspects empty replies and headers too, and applies rules to errors
and redirects. Valid JSON is inspected regardless of media type, including
repeated keys. With JSON selectors, malformed or incomplete JSON candidates fail
closed. A failed or unsafe inspection returns `filter_failed` without the
upstream response. The upstream operation may already have happened. Check
state before retrying a write. See [protocol](PROTOCOL.md#failures).

A true `filtered` flag means a body or header was changed or a header removed.
Treat the reply as partial. A false flag does not guarantee that it contains no
secrets. Do not write a masked document back wholesale.
