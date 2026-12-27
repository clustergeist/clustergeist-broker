# Profile definitions, version 1

As a client author, supply a UTF-8 JSON file alongside your adapter. As an
operator, review the login destination, injection headers, credential issuance
paths and body rules before [enrollment](DEPLOYMENT.org). The definition is
public configuration. Supply the actual account and credential at the prompt.

For example, to send an opaque token in a header and remove two fields from
JSON responses:

```json
{
  "version": 1,
  "label": "example",
  "credential": {"kind": "static", "expiry": "none"},
  "inject": [{"header": "Authorization", "value": "Bearer {secret}"}],
  "response": {
    "denyPaths": [{"suffix": "/issue"}],
    "filter": {
      "requireJson": false,
      "drop": [{"names": ["token", "private_key"]}]
    }
  }
}
```

Supply `version`, `label` (1–64 printable ASCII characters), `credential` and
`inject`. `response` is optional. Use unique keys and only the fields described
here. Both the file and its compact, sorted representation must fit in 16 KiB.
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

List every credential issuance endpoint in `response.denyPaths`. Use up to 32
objects, each with one of `equals`, `suffix` or `contains` and a nonempty
printable ASCII path fragment of up to 512 characters. Write decoded paths.
Comparison ignores case, strips the query and percent-decodes the path once.
`equals` and `suffix` ignore trailing slashes on both sides. The login path is
automatically denied. A match withholds the response at any status, **not the
request**. Test alternate routes against the actual upstream API.

Without `response.filter`, all JSON fields pass through, including fields named
`token` or `password`. The mandatory echo checks cover known credentials, not
arbitrary transformations or newly issued secrets. Add explicit drop rules.

In `filter`, set `requireJson` to a boolean. With `true`, every nonempty body
must be JSON. With `false` or no filter, declared or detected JSON must still
parse strictly, including unique object keys. Other content passes the raw echo
check. Empty bodies need no parsing.

Use up to 128 rules total across the optional `shapes` and `drop` arrays.
Rules apply throughout the profile. For example:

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
matches. An exception can use any nonempty combination of conditions above.
It applies only to that rule. Other drops still apply and retained containers
are inspected recursively. Treat a reply marked `filtered` as partial.
