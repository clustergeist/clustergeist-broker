# Clustergeist Broker client protocol, version 1

Open a fresh Unix stream connection to the client socket for each request. Use a socket in a trusted directory. For concurrent calls, open separate connections. Send one frame and read one reply frame, then close. Use `clustergeist-brokerctl` for administration on the separate control socket.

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
- Up to 128 ASCII headers totaling at most 64 KiB. The entire JSON metadata object must also fit in 64 KiB. Omit authentication, cookies, `Host`, framing headers and `Range`. If sending `Accept-Encoding`, use `identity`.

## Reply

An upstream HTTP response, including a denial, has an integer status, an ordered header array and a boolean filtering signal. For example:

```json
{"status":403,"headers":[["Content-Type","application/json"]],"filtered":false}
```

Read the response body using B. Treat a filtered response as incomplete. Do not use a partial document to replace the original. A false filtering signal does not establish that arbitrary upstream content is free of sensitive data.

A broker failure has an `error` string matching `[a-z0-9_-]{1,80}` instead of an HTTP status, for example:

```json
{"error":"unsupported-version"}
```

Treat unknown error codes as failures. A transport failure, timeout or missing response can occur after upstream submission. Check the upstream state before retrying a write.

- `locked`: no current session, expired, or invalidated during the call. A write may already have reached the server.
- `busy`: the broker has no free worker or the origin is at capacity. Queue saturation may instead close the connection.
- `auth_failed`, `unavailable`: authentication rejected or temporarily unavailable. An API response with status 401 or 403 is a distinct HTTP result.
- `unsafe_response`, `filter_failed`: credential-bearing result, direct echo, or data that could not be safely inspected.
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

Pass `:body` as a `(vector (unsigned-byte 8))`, or omit it for an empty body. Pass and receive headers as lists of string pairs. To verify the peer before sending data, pass `:verify-peer` a function of the connected SBCL socket that signals an error on mismatch. The client uses a 120-second I/O deadline, subject to shorter enclosing deadlines. Handle `clustergeist-broker:broker-error` and inspect `clustergeist-broker:broker-error-code` for broker and wire failures.
