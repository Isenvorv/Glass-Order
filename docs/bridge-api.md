# Glass Order Bridge HTTP API (`docs/bridge-api.md`)

Practical cookbook for the local "Glass Order" bridge. Everything below is derived from
`crates/glassctl/src/bridge.rs` (route dispatch in `handle_api`, transport checks in
`handle_connection`, `serve`), plus `web/app.js` and `play.sh` where noted. The bridge is a
loopback HTTP server that serves the static UI (`/`, `/verifier/*`, `/evidence/*`) and an
authenticated JSON API under `/api/`.

## How to get the token

```bash
glassctl --state-dir .glassctl serve --port 8787 --web-dir web   # or: ./play.sh
```

Startup prints `Open URL:  http://127.0.0.1:8787/#token=<TOKEN>` (plus `Bind:` and `Read-only:`
lines). Read the token from there. `serve --token <T>` sets it explicitly; otherwise the bridge
generates a random 16-byte hex token (`generate_session_token`) and **the token changes every
run**. `play.sh` also honours `GLASS_BRIDGE_TOKEN` for a fixed token; that variable is read by the
launcher, not by the bridge.

## Transport and authentication rules

Checked in this order for every `/api/*` request, before route dispatch:

1. **Loopback bind only.** `serve` parses `127.0.0.1:<port>` and refuses any non-loopback bind
   ("bridge refuses to bind to non-loopback address"). There is no wildcard address.
2. **`Host`** must be `127.0.0.1:<port>`, `localhost:<port>`, `127.0.0.1`, or `localhost`.
   Otherwise `403` `{"error":"invalid Host header (loopback only)"}`.
3. **Body cap.** `Content-Length` is parsed; `> 1048576` bytes gives `413`
   `{"error":"request body exceeds 1 MiB limit"}` (exactly 1 MiB is allowed); a non-numeric value
   gives `400` `{"error":"invalid Content-Length"}`; a short read gives `400` text/plain
   `truncated body`.
4. **`Content-Type`.** A `POST` with a non-zero body must send `Content-Type: application/json`
   (parameters after `;` ignored). Otherwise `415`
   `{"error":"Content-Type must be application/json"}`.
5. **No query token.** Any `?token=` in the query string is rejected for all `/api/*` methods with
   `401` `{"error":"URL query token rejected; use Authorization Bearer or X-Glass-Token"}`.
6. **`Origin`.** For `POST` it is required and must be exactly `http://127.0.0.1:<port>` or
   `http://localhost:<port>` (http only). A missing header on `POST`, `Origin: null`,
   `https://...`, or any other value gives `403` `{"error":"Origin rejected"}`. `GET` does not
   require an `Origin` header, but a `GET` that sends a non-matching `Origin` is rejected the
   same way.
7. **Token.** Accepted as `Authorization: Bearer <token>` (also lowercase `bearer `) or
   `X-Glass-Token: <token>`, compared in constant time. `Cookie: glass_token=<token>` is honoured
   **only for non-POST requests**; a `POST` carrying only the cookie is rejected. Failure: `401`
   `{"error":"missing or invalid bridge session token"}`.
8. **Read-only mode.** `--read-only` (or `GLASS_READ_ONLY=1` via `play.sh`, which prints
   `/?judge=1#token=...`) rejects a mutating `POST` with `403`
   `{"error":"read-only judge mode enabled; device mutations disabled"}`. The mutation set is
   exactly `/api/epoch/open`, `/api/intent/send`, `/api/epoch/close`, `/api/slash`.
   `POST /api/status`, `POST /api/probe/live-trap` and `POST /api/qr` are **not** in that set and
   still succeed in read-only mode. Read-only is checked after auth, so an unauthenticated
   request to a read-only bridge gets `401`, not `403`.
9. Unknown route: `404` `{"error":"unknown api route"}`.

Non-`/api/` paths accept `GET`/`HEAD` only (`405` otherwise), reject path traversal with plain
`403 forbidden`, and return plain `404 not found` for a missing file. Responses set
`Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, and a restrictive
`Content-Security-Policy`; no `Access-Control-Allow-Origin` header is ever sent.

### Why the token is in the URL fragment

The fragment after `#` is never transmitted in an HTTP request, so the token cannot leak into
server logs or a `Referer` header. `web/app.js` reads it from `window.location.hash`, stores it in
`sessionStorage`, strips it from the visible URL with `history.replaceState`, and sends
`Authorization: Bearer <token>` on each fetch. A URL with `?token=` would be rejected at step 5.

### Why a bare `curl` gets 403

`curl -X POST http://127.0.0.1:8787/api/...` sends no `Origin` header. For `POST` the bridge
requires an `Origin` matching the bridge port, so the request stops at step 6 with
`403 {"error":"Origin rejected"}` — before the token is looked at. A bare `curl` `GET` does not
need `Origin`, but still needs a valid `Host` (curl supplies `127.0.0.1:8787`, which passes) and a
token.

### Working `curl` invocations

Required `POST` form (default port 8787):

```bash
TOKEN=<token from the Open URL>
curl -s -X POST http://127.0.0.1:8787/api/epoch/open \
  -H "Origin: http://127.0.0.1:8787" \
  -H "Authorization: Bearer $TOKEN"
```

`GET` (no `Origin` needed), and a `POST` with a JSON body:

```bash
curl -s http://127.0.0.1:8787/api/info -H "Authorization: Bearer $TOKEN"
curl -s -X POST http://127.0.0.1:8787/api/intent/send \
  -H "Origin: http://127.0.0.1:8787" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"user":"alice","message":"hello","nonce":1}'
```

## Routes

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/info` | bridge mode, read-only flag, enrolment status |
| GET, POST | `/api/status` | challenge-signed device status |
| POST | `/api/epoch/open` | open a new epoch |
| POST | `/api/intent/send` | seal and submit an intent, return receipt + token |
| POST | `/api/epoch/close` | close the current epoch |
| GET | `/api/epoch/export` | export one epoch (open, accepted, receipts, close) |
| POST | `/api/probe/live-trap` | hostlink `TYPE_LIVE_TRAP` frame, verbatim |
| POST | `/api/slash` | on-chain fraud proof through Foundry `cast` |
| GET | `/api/receipt/lookup` | resolve a `GO1C:` locator to receipt + `GO1.` token |
| POST | `/api/qr` | encode arbitrary text as a module matrix |

All are subject to the transport/auth checks above. Route-specific errors are listed below; every
route can also return the `401`/`403`/`413`/`415` transport errors.

- **`GET /api/info`** — no body or query. `200` `{"mode", "readOnly", "enrolled", "deviceId",
  "fingerprint"}`; `mode` is `REAL BOARD` with `--hid`, else `LOCAL EMULATOR`; `deviceId` and
  `fingerprint` are `null` when not enrolled. Descriptor load failures are swallowed, so this
  route reports no device errors.
- **`GET|POST /api/status`** — no body or query (a `POST` may carry an empty body). Loads the
  descriptor from the state dir, falling back to `GetDescriptor` over the device link, then
  issues `ChallengeStatus` with a fresh 32-byte nonce and verifies signature and echoed nonce.
  `200` `{"status": <hex JSON>, "fingerprint", "device_public_key": {"device_id", "fingerprint",
  "signing_public_key", "encryption_public_key", "suite_id"}}`. `502` `"unexpected descriptor"`,
  device call failure, `"device status signature/nonce check failed"`, or `"unexpected status
  response"`; `400` device link error while fetching the status.
- **`POST /api/epoch/open`** — no body. Ensures a descriptor exists (fetching and persisting it if
  necessary), calls `OpenEpoch`, verifies the signature, writes `open_epoch_<epoch>.json` to the
  state dir. `200` `{"open": <hex JSON signed EpochOpen>}`; `400` device link error; `502`
  `"unexpected descriptor"`, `"open sig invalid"`, `"unexpected open response"`; `403` in
  read-only mode.
- **`POST /api/intent/send`** — body `{"user": <string>, "message": <string>, "nonce": <u64>}`,
  `nonce` defaulting to `1`. Verifies a fresh challenge status is in `EpochState::Open`, reloads
  the local `EpochOpen` and checks it against that status (epoch and beacon commitment), signs an
  intent under a demo user key derived from `user`, seals a cell, and submits it. `200`
  `{"receipt": <hex JSON signed receipt>, "token": "GO1...."}`. `400` `"invalid JSON"`, descriptor
  load error, device link error, `"device not in verifiable Open state"`, `"missing local
  EpochOpen for active epoch"`, `"stale or forged EpochOpen vs fresh device status"`, or an intent
  signing error; `502` `"unexpected status"`, `"invalid receipt signature"`, `"unexpected submit
  response"`; `403` in read-only mode. `nonce` is client-supplied and is not deduplicated by the
  bridge.
- **`POST /api/epoch/close`** — no body. Calls `CloseEpoch`, verifies the signature, writes
  `close_epoch_<epoch>.json`. `200` `{"close": <hex JSON signed EpochClose>}`; `400` descriptor
  load error or device link error; `502` `"invalid close signature"`, `"unexpected close
  response"`; `403` in read-only mode.
- **`GET /api/epoch/export`** — query `epoch=<u64>`, defaulting to `1` when absent or unparseable.
  `200` `{"device_public_key": {...}, "epoch_open": <hex JSON>, "accepted": [{"sequence",
  "final_position", "tx_id", "cell_hash", "intent_hex"}], "receipts": [[<"NNNN.json">, <hex JSON
  receipt>]], "close": <hex JSON>}`; `receipts` entries are two-element arrays, not objects. `400`
  descriptor load error or device link error; `502` `"unexpected export response"`.
- **`POST /api/probe/live-trap`** — no documented body (the handler ignores it). Sends a
  `TYPE_LIVE_TRAP` frame over the hostlink. `200` the frame parsed as JSON, or `{"raw": <string>}`
  when it is not valid JSON; `502` hostlink error.
- **`GET /api/receipt/lookup`** — query `epoch=<u64>` and `seq=<u64>`, both required. Resolves the
  `GO1C:<epoch>:<seq>:<tx12>:<root12>` locator scanned off the OLED: exports the epoch, finds the
  accepted intent at `seq`, takes the receipt from the export or fetches it with `GetReceipt`,
  verifies the receipt signature against the enrolled device key, and checks that the receipt's
  epoch/sequence match the query. `200` `{"epoch", "sequence", "tx_id", "final_position",
  "locator", "receipt": <hex JSON>, "token": "GO1...."}`; `token` is the portable `GO1.` receipt
  token the offline verifier (`verifier/js/receipt.html`) consumes. `400` `"epoch and seq query
  parameters are required (u64)"`, descriptor load error, or device link error; `404` no accepted
  intent at that sequence in that epoch; `500` receipt token encoding failed; `502` `"unexpected
  export response"`, `"unexpected get_receipt response"`, `"receipt signature did not verify
  against the enrolled device key"`, `"device returned a receipt for a different
  epoch/sequence"`. The returned `locator` is regenerated in the firmware's exact shape: `tx12` is
  bytes `0..6` of `tx_id` and `root12` is bytes `0..4` followed by `30..31` of `transcript_root`
  (six bytes each, hex encoded, so both fields are 12 characters - the root deliberately skips the
  middle so that the head and tail of the root are both visible). The same `root[30..32]` shape is
  what PID 8 prints beside the on-panel QR, so a locator read off the glass and a locator returned
  by this route are byte-identical for the same receipt.
- **`POST /api/qr`** — body `{"data": <string>}`. `200` `{"width": <modules>, "rows": [<string of
  "0"/"1">]}` where `"1"` is a dark module; `400` `"bad json: <error>"` or `"qr encode failed:
  <error>"`.

### `POST /api/slash` in detail

Runs Foundry `cast` for a permissionless fraud proof against `GlassLog.sol` on a local Anvil node.
It executes `cast` with an explicit argv array — never a shell string — after validating every
value as hex or decimal. Unknown JSON fields are rejected (`deny_unknown_fields`); see
`docs/setup.md` section 7 for the contract preconditions.

Body: `kind` (`stake`, `beacon`, or `reorder`), `device_id` (exactly 32 bytes hex, `0x` optional),
`epoch` for `beacon`/`reorder` (must be `>= 1`), `tx_id_a` and `tx_id_b` for `reorder` (each
exactly 32 bytes hex, and different), and optional `value_wei` for `stake` (decimal wei string,
default `1000000000000000000`, i.e. 1 ether).

The executed command is `cast send --rpc-url <GLASS_ANVIL_RPC> --private-key <GLASS_ANVIL_KEY>
<GLASS_LOG_ADDR> <signature> <args...>` with `stake` → `stakeSequencerBond(bytes32)`, args
`device_id --value <value_wei>`; `beacon` → `slashForBeaconFraud(bytes32,uint64)`, args
`device_id epoch`; `reorder` → `slashForReorder(bytes32,uint64,bytes32,bytes32)`, args
`device_id epoch tx_id_a tx_id_b`.

| Variable | Default | Validation |
| --- | --- | --- |
| `GLASS_LOG_ADDR` | none (required) | 20 bytes hex; unset → `503` with a hint |
| `GLASS_ANVIL_RPC` | `http://127.0.0.1:8545` | `http(s)://` URL, no whitespace/control chars |
| `GLASS_ANVIL_KEY` | well-known public Anvil account #0 key | 32 bytes hex |
| `GLASS_CAST_BIN` | `~/.foundry/bin/cast(.exe)` if present, else `cast` on `PATH` | executable path |

Responses: `200` `{"ok": true, "kind", "signature", "contract", "rpc", "cast": <stdout>}`. `400`
bad JSON (`"bad slash request: ..."`), invalid hex/length for `device_id`, `tx_id_a` or `tx_id_b`,
`"value_wei must be a decimal wei amount"`, `"epoch must be >= 1"`, `"tx_id_a and tx_id_b must
differ"`, or `"unknown slash kind '<x>' (expected stake|beacon|reorder)"`. `500` `GLASS_ANVIL_RPC`
is not an http(s) URL, `GLASS_LOG_ADDR` is not 20 bytes of hex, or `GLASS_ANVIL_KEY` is not 32
bytes of hex. `503` `GLASS_LOG_ADDR` is not set (`"GLASS_LOG_ADDR is not set; deploy GlassLog.sol
with forge and export its address"` plus a `hint`). `502` `cast` failed: `{"ok": false, "kind",
"error"}` with the last three stderr lines. `403` in read-only mode. All validation happens before
the environment is read or a process is spawned.

## Not verified here

- This is not a security proof. It documents the checks present in `bridge.rs`; it does not claim
  the bridge is safe against a local attacker, a browser on the same host, or a compromised UI.
- No process was launched: no bridge was started, no HTTP request was actually sent, and the
  `curl` examples are assembled from the code, not from an observed exchange.
- `/api/slash` calls against a real chain are not exercised. They depend on a deployed
  `GlassLog.sol`, a running Anvil node, a funded key, and the contract preconditions in
  `docs/setup.md` section 7. `cast` itself is not verified to be installed.
- No physical Dabao board was used. Device-facing routes (`/api/status`, `/api/epoch/open`,
  `/api/intent/send`, `/api/epoch/close`, `/api/epoch/export`, `/api/receipt/lookup`,
  `/api/probe/live-trap`) depend on a reachable `ordererd`/`hostlink` device or the hosted
  emulator, which was not started.
- The static-file routes and their content types are mentioned only for context, not documented in
  full.
- The exact JSON body of `status`, `open`, `close` and `receipt` statements is defined by
  `glass-proto`, not by `bridge.rs`; only the top-level hex-JSON wrapper is documented.
- TLS is absent: the bridge is plain HTTP on loopback. `UNVERIFIED`: whether any deployment wraps
  it in a proxy (the `Host`/`Origin` checks assume there is none).
