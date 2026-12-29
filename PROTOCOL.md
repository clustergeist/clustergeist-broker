# Clustergeist Broker client protocol, version 1

Open a fresh Unix stream connection to the client socket for each request. Use a socket in a trusted directory. For concurrent calls, open separate connections. Send one frame and read one reply frame, then close. Use `clustergeist-brokerctl` for administration on the separate control socket.

The installed client socket is `/run/clustergeist-broker/broker.sock`. Connect as the configured local UID. Use the profile name supplied by the operator. The operator installs the [profile definition](DEFINITIONS.md) at enrollment. The client chooses the API operation, not the origin, credentials or response policy.

## Frame

| Offset | Size (bytes) | Value |
| --- | ---: | --- |
| 0 | 3 | ASCII `CGB` |
| 3 | 1 | Protocol version, binary `0x01` |
| 4 | 4 | Metadata length M, unsigned big-endian, 1 to 65,536 |
| 8 | 4 | Body length B, unsigned big-endian, 0 to 16,777,216 |
| 12 | M | One UTF-8 JSON object, unique keys |
| 12 + M | B | Raw body bytes |

Count octets, not characters. Do not add delimiters, a newline or base64 encoding. Check both lengths before allocating. Use the same version in both directions. Reject unsupported versions (`unsupported-version`) without fallback or replay. Other framing errors include `invalid-frame`, `truncated-frame` and `frame-too-large`. On a broken connection a reply may be impossible.

## Request

Example metadata for a request with no body:

```json
{"profile":"lab","method":"GET","target":"/v1/items?tag=a%2Fb&tag=c","headers":[["Accept","application/json"]]}
```

Supply the profile name and HTTP method as strings. Use the exact encoded origin-relative target, including the query. Supply headers as an ordered array of two-string arrays, or `[]`. Preserve duplicate headers. Leave authority, authentication and transport framing to the broker. Send only the application payload in the body.

The HTTPS origin is fixed by the profile. The transport accepts:

- An ASCII HTTP method token of at most 64 characters, excluding `CONNECT`, `TRACE` and `TRACK`. Use an empty body with `HEAD`.
- A target of up to 8,192 printable ASCII characters beginning with a single slash. Encode spaces, `#` and backslashes.
- Up to 128 ASCII headers totaling at most 64 KiB. The entire JSON metadata object must also fit in 64 KiB. Omit `Host`, framing headers, proxy credentials and `Range`. If sending `Accept-Encoding`, use `identity`.

Profiles with `requireJsonPrefixes` impose a stricter grammar on every request
path: only ASCII unreserved characters and `/`, without repeated slashes or
`.` and `..` segments. One trailing slash is permitted. Percent escapes are
not accepted in the path. The query is unchanged. Invalid paths are rejected
before authentication or forwarding. See [response policy](DEFINITIONS.md#response-policy).

Omit every header injected by the profile, including account-only headers. Reserved names also include `Authorization`, `Cookie`, `Cookie2`, `X-Auth-Token`, `X-Api-Key`, `X-Access-Tokens`, `X-*-User-Name` and `X-*-User-Token`. For collision checks, names are case-insensitive and underscores count as hyphens.

## Body secrets

For a JSON request, reference an operator-provisioned secret by name without sending its value. Add `bodySecrets` to the metadata, for example:

```json
{"profile":"lab","method":"POST","target":"/v1/items","headers":[["Content-Type","application/json"]],"bodySecrets":[{"pointer":"/bmc/password","secret":"rack17-bmc"}]}
```

The body must contain `null` at `/bmc/password`. The broker replaces that value with the secret encoded as a JSON string. Other body bytes are preserved. Provide an array of 1 to 64 references with exact RFC 6901 pointers of at most 2,048 characters each. Each must name an existing `null` value; the root, duplicate and overlapping destinations are rejected. JSON must be UTF-8 with unique object keys. Use a single `Content-Type` header with a JSON media type and omit incompatible content encodings and body digests.

All clients of an unlocked profile can use its named body secrets. The upstream service can echo a secret, retain it for later reads or forward it to a destination. Response filtering applies only as configured; it is not a guarantee against disclosure. Choose references and operations accordingly.

Older brokers reject the extra metadata field. Do not retry without it: a literal `null` may have different effects. As with other writes, check upstream state before retrying after a timeout.
## Reply

An upstream HTTP response, including a denial, has an integer status, an ordered header array and a boolean filtering signal. For example:

```json
{"status":403,"headers":[["Content-Type","application/json"]],"filtered":false}
```

Read the response body using B. Expect `filtered: true` if the broker withheld headers or redacted JSON values. A matched field retains its name and its value becomes the JSON string `"[REDACTED BY CLUSTERGEIST BROKER]"`, regardless of the original type. Bytes outside the replaced values are preserved. The marker can also appear in upstream data, so use `filtered` to detect broker filtering. When values are redacted, the broker removes `Content-Length`, `Digest`, `Content-Digest`, `Repr-Digest`, `Content-MD5`, `ETag` and `Last-Modified`. Treat a filtered response as incomplete. Do not use a partial document to replace the original.

The enrolled field rules apply at every HTTP status. A path match alone does not set `filtered`. A false flag makes no guarantee that the data is safe. The broker compares fields only with configured names and structure, not with credential values.

On paths covered by `requireJson` or `requireJsonPrefixes`, nonempty bodies must parse as JSON with unique object keys. Prefixes cover their path and descendants on segment boundaries, including error responses. Uncovered bodies pass through without field filtering. Empty bodies need no parsing. See [response policy](DEFINITIONS.md#response-policy) for coverage and header filtering.

## Failures

A broker failure has an `error` string matching `[a-z0-9_-]{1,80}` instead of an HTTP status, for example:

```json
{"error":"unsupported-version"}
```

Treat unknown error codes as failures. A transport failure, timeout or missing response can occur after upstream submission. Check the upstream state before retrying a write.

- `locked`: no current session, expired, or invalidated during the call. A write may already have reached the server.
- `busy`: the broker has no free worker or the origin is at capacity. Queue saturation may instead close the connection.
- `auth_failed`, `unavailable`: authentication rejected or temporarily unavailable. An API response with status 401 or 403 is a distinct HTTP result.
- `filter_failed`: failed inspection, including malformed JSON or duplicate keys. The upstream body is not returned.
- `invalid-request`, `invalid-origin`, `invalid-headers`, `conflicting-header`: check request fields and profile settings.
- `transport-error`, `upstream-timeout`: upstream connection or transfer failed. The HTTPS transport allows 5 seconds to connect and 30 seconds total per exchange.
- `invalid-response`, `unsupported-response`, `response-too-large`: response could not be returned. Partial responses (206), non-identity content encodings and trailers are unsupported.

## Common Lisp (SBCL)

```lisp
(multiple-value-bind (status headers bytes filtered-p)
    (clustergeist-broker:request socket-path "lab" "GET" "/v1/items?tag=a%2Fb&tag=c"
                                 :headers '(("Accept" . "application/json")))
  (values status headers bytes filtered-p))
```

Pass `:body` as a `(vector (unsigned-byte 8))`, or omit it for an empty body. For injection, pass `:body-secrets` as an alist of JSON pointers and provisioned names, for example `'(("/bmc/password" . "rack17-bmc"))`. Pass and receive headers as lists of string pairs. To verify the peer before sending data, pass `:verify-peer` a function of the connected SBCL socket that signals an error on mismatch. The client uses a 120-second I/O deadline, subject to shorter enclosing deadlines. Handle `clustergeist-broker:broker-error` and inspect `clustergeist-broker:broker-error-code` for broker and wire failures.
