# Profile definitions, version 1

As a client author, supply a UTF-8 JSON file alongside your adapter. As an
operator, review the login destination, injection headers, credential issuance
paths and body rules before [enrollment](DEPLOYMENT.org). The definition is
public configuration. Supply the actual account and credential at the prompt.

For example, send an opaque token in a header, drop `private_key` across the
profile and drop `result.token` only on `/issue`:

```json
{
  "version": 1,
  "label": "example",
  "credential": {"kind": "static", "expiry": "none"},
  "inject": [{"header": "Authorization", "value": "Bearer {secret}"}],
  "response": {
    "filter": {
      "requireJson": false,
      "drop": [
        {"names": ["private_key"]},
        {"paths": [{"equals": "/issue"}], "parents": ["result"], "names": ["token"]}
      ]
    }
  }
}
```

Supply `version`, `label` (1–64 printable ASCII characters), `credential` and
`inject`. For static credentials, `response` is optional. Use unique keys and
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

Also add `{"paths":[{"equals":"/session"}],"names":["access"]}` to
`response.filter.drop`. For password login, cover `tokenField` with a drop
using only `names` or `nameContains` and optional `paths` matching the login
route without a trailing slash. A profile-wide drop also works. The broker's
own login is private. A client request to that route gets the filtered reply.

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

Apply `shapes` and `drop` rules at every HTTP status. In the example above,
for both 200 and 403 on `/issue`, the client receives `{"result":{"id":7},"owner":"sam"}`
from `{"result":{"token":"new","id":7},"owner":"sam"}` with `filtered: true`.
On `/other` the same body passes through unchanged. A path match alone neither
removes fields nor marks the reply as filtered.

To scope a shape or drop, supply `paths` with 1–32 alternatives. Each object
takes one of `equals`, `suffix` or `contains` with a decoded printable ASCII
string of 1–512 characters. Match case-insensitively after stripping the query
and percent-decoding the path once. `equals` and `suffix` ignore trailing
slashes on both sides. Supply at least one non-slash character in a suffix.
Omit `paths` to apply the rule everywhere. Combine all matching rules with
the profile-wide rules. Review alternate routes and add shape checks for
containers that must have a particular structure.

Without `response.filter`, all JSON fields pass through, including fields named
`token` or `password`. The mandatory echo checks cover known credentials, not
arbitrary transformations or newly issued secrets. Add explicit drop rules.

For a matching `paths` selector or the login route, nonempty bodies must be
JSON objects or arrays. Elsewhere set `requireJson` to `true` to require JSON
for every nonempty body, or `false` to allow other content. Always use a
boolean in `filter`. Declared or detected JSON must parse strictly with unique
object keys. Empty bodies need no parsing. Echo checks precede field removal.

Use up to 128 rules total across the optional `shapes` and `drop` arrays.
For example:

```json
{
  "requireJson": true,
  "shapes": [{"names": ["rows"], "expect": "record-array-or-null"}],
  "drop": [
    {"names": ["value"], "parents": ["rows", null, "groups"]},
    {"nameContains": ["password"],
     "except": {"names": ["passwordSet"], "type": "boolean"}}
  ]
}
```

Each rule needs `names` or `nameContains`. All supplied conditions must match:

- `names` matches any listed key, `nameContains` any listed substring. For
  names and ancestry, lowercase and discard non-alphanumeric characters.
  `private_key` and `Private-Key` therefore match the same field.
- `parents` matches a nearest-first prefix of enclosing field names. A `null`
  matches one existing position. `ancestors` requires all listed names anywhere
  in the chain. Arrays introduce no names or positions.
- `type` and `typeNot` take one of `object`, `array`, `number`, `string`,
  `boolean` or `null`. `valuesIn` matches any listed JSON scalar without
  coercion. String values are case-sensitive.

Use nonempty lists with up to 16 entries for ancestry or 64 otherwise. Limit
string entries to 128 UTF-8 bytes. Avoid duplicate rules and duplicate entries
except for repeated positions in `parents`.

All matching shapes must pass before evaluating drops. `expect` accepts
`object-or-null`, `record-array-or-null` (array of objects or null), or
`object-of-record-arrays-or-null` (object whose values meet the preceding
condition, or null). A mismatch rejects the response with `filter_failed`.

A matching drop removes the whole field unless its optional `except` selector
matches. Use field conditions only inside `except`, not `paths`.
It applies only to that rule. Other drops still apply and retained containers
are inspected recursively. Treat a reply marked `filtered` as partial.
