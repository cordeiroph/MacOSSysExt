# macOS System Extension Monitor

A macOS Endpoint Security monitor that captures kernel-level system events and streams them in real-time to multiple concurrent client processes over gRPC.

## Overview

The server runs as root with the `com.apple.developer.endpoint-security.client` entitlement. It hooks into the macOS [Endpoint Security framework](https://developer.apple.com/documentation/endpointsecurity) via CGo and exposes a bidirectional gRPC stream that any number of processes can subscribe to. Each client declares the event types it wants; the server subscribes to the kernel only for the union of what connected clients have requested — and unsubscribes when no client needs a type any more. For AUTH events, clients vote allow/deny; if any client votes deny the kernel operation is blocked.

> **Note — implemented event types:** the current implementation covers a representative subset of the ES event catalogue (`open`, `exec`, `fork`, `exit`, `rename`, `unlink`, `write`). The macOS Endpoint Security framework exposes many more (`create`, `mount`, `signal`, `mprotect`, `iokit_open`, …). Adding a new event type is a small, mechanical change across four files — see [Adding a new event type](#adding-a-new-event-type) below.

## Features

- **AUTH events** — intercept and allow/deny `open(2)`, `exec(2)` in real time
- **NOTIFY events** — observe `fork`, `exit`, `rename`, `unlink`, `write`, and more (read-only, no decision required)
- **Multi-client fan-out** — any number of processes subscribe simultaneously; each gets its own filtered stream
- **Fast deny** — the first deny vote immediately blocks the operation; remaining clients' votes are not waited on
- **Client-driven ES subscriptions** — sysext subscribes to only the union of event types requested by connected clients; unused types are unsubscribed when the last interested client disconnects
- **Per-client filtering** — subscribe by event type, process path prefix, or binary name glob
- **Graceful timeout** — AUTH events auto-allow after 4 s (controller) with a 5 s sysext safety net
- **Drop counter** — per-client atomic counter tracks buffer-full drops; exposed via `EventBus.Stats()`
- **Configurable buffers** — per-client channel size is tunable via `Config.NotifyBufSize`
- **Transport options** — TCP or Unix domain socket; optional TLS or mTLS with SPKI cert pinning
- **Bearer token auth** — shared secret with constant-time comparison
- **Structured logging** — JSON output via `log/slog`

## Requirements

| Requirement | Notes |
|---|---|
| macOS 10.15+ | Endpoint Security framework minimum |
| Xcode / Command Line Tools | CGo requires a C++ compiler |
| Root at runtime | `sudo ./file-monitor` |
| ES entitlement | `com.apple.developer.endpoint-security.client` — requires an Apple-signed provisioning profile or SIP-disabled boot args for development |

## Architecture

![Architecture](docs/architecture.png)

### Package layout

```
macosSysExt/
├── cmd/
│   ├── server/        # file-monitor binary (root, ES entitlement)
│   └── client/        # sample subscriber process
├── internal/
│   ├── sysext/        # CGo bridge to Endpoint Security; event queue (512-entry)
│   ├── eventbus/      # client registry, fan-out, compiled path filtering, drop counter
│   ├── authagg/       # AUTH decision aggregation with per-event timeout
│   ├── certpin/       # SPKI SHA-256 certificate pinning helpers
│   ├── controller/     # wires all components; adapter types for each interface boundary
│   └── grpc/          # gRPC transport; session ID generation; TLS/mTLS; serve-error propagation
└── pkg/
    └── monitor/       # shared message types (JSON-over-gRPC); service definition
```

### Component responsibilities

| Component | Responsibility |
|---|---|
| `sysext` | CGo bridge; starts with no ES subscriptions; exposes `Subscribe`/`Unsubscribe` to adjust the active event set at runtime; enqueues to a 512-entry buffered channel; forwards to `EventReceiver` on a dedicated goroutine; manages 5 s safety-net timer per AUTH event |
| `eventbus` | Thread-safe registry of connected sessions; tracks a reference-counted union of active event types; `Add` returns newly-needed types, `Remove` returns now-unused types; fans events out with per-client type and path filtering (patterns compiled at subscription time); 1 ms grace period before dropping; per-client drop counter |
| `authagg` | Collects `allow/deny` votes from exactly the sessions that received each AUTH event; resolves immediately on first deny, after all-allow, or after 4 s timeout; handles client disconnect mid-vote |
| `certpin` | Loads SPKI SHA-256 pins from PEM cert files; provides `VerifyPeerCertificate` callbacks for mTLS pinning on both client and server |
| `controller` | Wires components via thin adapter types (`esEventReceiver`, `grpcMessageHandler`); drives sysext subscribe/unsubscribe as clients connect and disconnect; owns component lifecycle; monitors for fatal gRPC serve errors |
| `grpc` | gRPC bidirectional stream; 5 ms fast-fail detection in `Init`; exposes `ServeErr()` channel for late failures; constant-time bearer token check; TCP and Unix socket support; optional TLS/mTLS |

### Adapter types

`controller` uses two thin adapter structs to make each interface boundary explicit:

```
Handler ──► esEventReceiver    ──► sysext.EventReceiver
        ──► grpcMessageHandler ──► grpcserver.MessageHandler
```

This allows inserting middleware (metrics, rate-limiting) between layers without modifying `Handler`.

## Event Flows

### AUTH event (intercept + vote)

![AUTH event flow](docs/auth-flow.png)

Key properties:
1. The CGo callback copies all C data to Go memory and returns immediately (enqueues to a buffered channel).
2. The `sysext` dispatch goroutine registers a 5 s safety-net timer *before* calling `HandleEvent`, so `RespondAuth` always finds a valid entry.
3. The `Aggregator` tracks the *exact set* of session IDs that received each event. A session that did not receive the event cannot influence the outcome.
4. **First deny wins immediately** — as soon as one client votes deny, `respond` is called and the event is resolved. Remaining clients' pending votes are ignored.
5. All-allow resolves only after every client in the expected set has replied.
6. On client disconnect, `Aggregator.ClientDisconnected` resolves any events that were waiting on that client, preventing a 5 s stall. Because a deny always resolves the event first, any event reaching `ClientDisconnected` had only allow votes and resolves as allow.
7. Timeout auto-allows after 4 s if not all clients have responded.

### NOTIFY event (observe only)

![NOTIFY event flow](docs/notify-flow.png)

No response is required. Events that fail the per-client filter are skipped without touching the client's buffer. If the buffer is full, the server waits up to 1 ms before dropping the event and incrementing the client's drop counter.

## Initial setup

Before building you must create a `config.mk` file that provides your Apple Developer signing identities and provisioning profiles. This file is gitignored and must never be committed.

### 1. Create `config.mk`

```bash
cp config.mk.example config.mk
```

Open `config.mk` and fill in every variable:

| Variable | Description |
|---|---|
| `TEAM_ID` | Your 10-character Apple Developer Team ID — visible in Xcode → Settings → Accounts or at developer.apple.com → Membership |
| `BUNDLE_ID` | The reverse-DNS bundle identifier you registered for this system extension (e.g. `com.example.myapp.sysext`) |
| `SIGN_IDENTITY` | Full name of your **Developer ID Application** certificate from Keychain Access — used for `make sign` / `make notarize` |
| `DEV_SIGN_IDENTITY` | Full name of your **Apple Development** certificate from Keychain Access — used for `make dev` / `make dev-adhoc` |
| `PROVISION_PROFILE` | Local path to your distribution `.provisionprofile` (must include `com.apple.developer.endpoint-security.client`) |
| `DEV_PROVISION_PROFILE` | Local path to your development `.provisionprofile` (same entitlement requirement — see [Apple approval](#endpoint-security-entitlement)) |
| `NOTARY_PROFILE` | Keychain profile name configured via `xcrun notarytool store-credentials` — used for `make notarize` |

### 2. Entitlements are generated automatically

`entitlements.plist` is generated from `entitlements.plist.tmpl` at build time using `TEAM_ID` and `BUNDLE_ID` from `config.mk`. You never edit `entitlements.plist` directly — it is also gitignored. The template substitutes two placeholders:

| Placeholder | Replaced with |
|---|---|
| `@@TEAM_ID@@` | `TEAM_ID` from `config.mk` |
| `@@BUNDLE_ID@@` | `BUNDLE_ID` from `config.mk` |

The generated file is placed at the repo root as `entitlements.plist` and is passed to `codesign` during every build. Run `make clean` to remove it along with the build output.

### Endpoint Security entitlement

The `com.apple.developer.endpoint-security.client` entitlement requires explicit approval from Apple before it can be included in a provisioning profile. Request access at:

> https://developer.apple.com/contact/request/system-extension

Until approval is granted you can use `make dev-adhoc` on a machine with SIP partially disabled — see the `dev-adhoc` target comment in the Makefile for the exact boot-args required.

## Building

```bash
# One-time setup: copy and edit the signing config (see Initial setup above)
cp config.mk.example config.mk
$EDITOR config.mk

# Build both binaries into build/bin/ (also generates entitlements.plist)
make build

# Generate TLS certificates (CA + server + client) into build/certs/
make certs

# Development build (sign with Apple Development cert + provisioning profile)
make dev

# Ad-hoc build for SIP-disabled machines
# Requires boot-args: amfi_get_out_of_my_way=0x1 cs_enforcement_disable=1
make dev-adhoc
```

## Running

### Server

```bash
# Plaintext TCP
sudo ./build/bin/file-monitor -addr :50051 -token mysecret

# Unix domain socket (local processes only — no network exposure)
sudo ./build/bin/file-monitor -addr unix:///tmp/es-monitor.sock -token mysecret

# TLS
sudo ./build/bin/file-monitor -addr :50051 -token mysecret \
  -cert certs/server.crt -key certs/server.key

# mTLS with cert pinning (recommended for network deployments — see below)
sudo ./build/bin/file-monitor -addr :50051 -token mysecret \
  -cert certs/server.crt -key certs/server.key \
  -client-cert certs/client.crt
```

### Client

```bash
# TCP (plaintext)
./build/bin/file-monitor-client -addr localhost:50051 -id my-agent -token mysecret

# Unix socket
./build/bin/file-monitor-client -addr unix:///tmp/es-monitor.sock -id my-agent -token mysecret

# TLS with CA chain validation
./build/bin/file-monitor-client -addr localhost:50051 -id my-agent -token mysecret -ca ca.crt

# mTLS with cert pinning (recommended)
./build/bin/file-monitor-client -addr localhost:50051 -id my-agent -token mysecret \
  -server-cert certs/server.crt \
  -cert certs/client.crt -key certs/client.key
```

### mTLS with cert pinning

Generate certificates with `make certs`, then run server and client with mutual TLS and SPKI cert pinning:

```bash
# Generate CA, server cert, and client cert
make certs

# Server: TLS + accept only the pinned client certificate
sudo ./build/bin/file-monitor \
  -cert certs/server.crt -key certs/server.key \
  -client-cert certs/client.crt

# Client: connect with SPKI-pinned server cert + present client cert
./build/bin/file-monitor-client \
  -server-cert certs/server.crt \
  -cert certs/client.crt -key certs/client.key
```

**How it works:**

- The server pins the client by loading `certs/client.crt` and computing its SPKI SHA-256 fingerprint. Any connecting client that does not present that exact certificate is rejected.
- The client pins the server by loading `certs/server.crt` and computing its SPKI SHA-256 fingerprint. Standard chain validation is replaced by this pin check, which handles self-signed certificates.
- The pin is the SHA-256 of the SubjectPublicKeyInfo DER encoding — the same algorithm as HTTP Public Key Pinning (RFC 7469). The pin survives certificate renewal as long as the key pair is unchanged.

### Server flags

| Flag | Default | Description |
|---|---|---|
| `-addr` | `:50051` | Listen address (`host:port` or `unix:///path`) |
| `-token` | _(empty)_ | Shared bearer token (empty = no auth) |
| `-cert` | _(empty)_ | TLS certificate file — enables TLS when set |
| `-key` | _(empty)_ | TLS private key file |
| `-client-cert` | _(empty)_ | Expected client certificate — enables mTLS with cert pinning (requires `-cert`/`-key`) |

### Client flags

| Flag | Default | Description |
|---|---|---|
| `-addr` | `localhost:50051` | Server address (`host:port` or `unix:///path`) |
| `-id` | `es-client` | Display label sent to the server for logging |
| `-token` | _(empty)_ | Shared bearer token (must match server `-token`) |
| `-ca` | _(empty)_ | CA certificate file — enables TLS (chain validation) |
| `-server-cert` | _(empty)_ | Server certificate file — enables TLS with SPKI cert pinning |
| `-cert` | _(empty)_ | Client certificate file — enables mTLS when set |
| `-key` | _(empty)_ | Client private key file (required with `-cert`) |

## Subscription filtering

Each client sends a `SubscriptionConfig` as the first message. The server uses `event_types` both to update the kernel-level ES subscription (via `sysext.Subscribe`) and to filter which events are forwarded to each individual client.

**Important:** only event types listed in `event_types` will ever be delivered to that client. If no client subscribes to a given event type, the server will not subscribe to it at the kernel level — the ES framework will not deliver those events at all, keeping system overhead minimal.

### Event types

Subscribe to any subset of the available event types:

| Constant | Value | Description |
|---|---|---|
| `ESEventNotifyOpen` | 1 | File open — NOTIFY (observe only) |
| `ESEventAuthOpen` | 2 | File open — AUTH (interceptable) |
| `ESEventNotifyExec` | 3 | Process exec — NOTIFY (observe only) |
| `ESEventAuthExec` | 4 | Process exec — AUTH (interceptable) |
| `ESEventNotifyFork` | 5 | Fork — NOTIFY (observe only) |
| `ESEventNotifyExit` | 6 | Process exit — NOTIFY (observe only) |
| `ESEventAuthUnlink` | 7 | File delete — AUTH (interceptable) |
| `ESEventNotifyUnlink` | 8 | File delete — NOTIFY (observe only) |
| `ESEventAuthRename` | 9 | File rename — AUTH (interceptable) |
| `ESEventNotifyRename` | 10 | File rename — NOTIFY (observe only) |
| `ESEventNotifyWrite` | 11 | File write — NOTIFY (observe only) |
| `ESEventAuthWrite` | 12 | File write — AUTH (interceptable) |

### Path filtering

`IgnoredProcessPaths` and `WatchedProcessPaths` accept patterns with the following semantics:

| Pattern form | Example | Matches |
|---|---|---|
| Absolute path prefix | `/usr/bin` | `/usr/bin/bash`, `/usr/bin/python3` — NOT `/usr/binary` |
| Binary name glob | `python*` | `/usr/bin/python3`, `/usr/local/bin/python` |
| Exact binary name | `bash` | `/bin/bash`, `/usr/local/bin/bash` |

`IgnoredProcessPaths` lists process paths the client does not care about — matching events are suppressed before dispatch. `WatchedProcessPaths`, when non-empty, restricts dispatch to only the processes the client cares about. Ignored paths are evaluated first, so an ignored path always wins over a watched one.

Patterns are compiled once at subscription time — no per-event re-parsing.

### Dynamic ES subscription lifecycle

The kernel subscription tracks the union of all connected clients' `event_types`:

| Event | Sysext action |
|---|---|
| Client A connects, requests `[AUTH_OPEN, NOTIFY_FORK]` | `es_subscribe(AUTH_OPEN, NOTIFY_FORK)` |
| Client B connects, requests `[NOTIFY_FORK, AUTH_EXEC]` | `es_subscribe(AUTH_EXEC)` — FORK already active |
| Client A disconnects | `es_unsubscribe(AUTH_OPEN)` — no other client wants it |
| Client B disconnects | `es_unsubscribe(AUTH_EXEC, NOTIFY_FORK)` — no clients remain |

Reference counts are maintained atomically inside `EventBus`. The caller (`controller`) drives the actual `sysext.Subscribe`/`sysext.Unsubscribe` calls based on the delta returned by `bus.Add` and `bus.Remove`.

## AUTH decision protocol

For AUTH events the client must send an `AuthDecision` response for every event it receives:

```json
{
  "decision": {
    "event_id": "<echo EventNotification.event_id>",
    "allow": true
  }
}
```

The sample client auto-allows all events. Replace the `if notif.IsAuth` block in `cmd/client/main.go` with your own policy.

## Wire format

Messages are JSON-encoded Go structs transported over gRPC (custom JSON codec — no protobuf compilation required). The `.proto` file in `api/` documents the schema but is not used for codegen.

## Observability

The server emits structured JSON logs via `log/slog`. Key log events:

| Event | Level | Key fields |
|---|---|---|
| Client connected | `INFO` | `label`, `session`, `events`, `ignored`, `watched` |
| Client disconnected | `INFO` | `label`, `session` |
| sysext unsubscribe failed on disconnect | `WARN` | `error` |
| Event dropped (buffer full) | `WARN` | `label`, `session`, `event_id`, `total_drops` |
| AUTH timeout — auto-allowing | `WARN` | `event_id`, `responded`, `expected` |
| gRPC server stopped unexpectedly | `ERROR` | `error` |

To inspect per-client drop counts at runtime, call `EventBus.Stats()` — it returns a `map[sessionID]uint64` snapshot without holding any lock longer than needed.

## Security notes

- The server must run as root and hold the ES entitlement; treat the process with the same trust level as a kernel extension.
- Use Unix domain sockets and filesystem permissions to restrict which processes can connect.
- Enable TLS (or mTLS with cert pinning) when running over a network interface.
- The bearer token uses `crypto/subtle.ConstantTimeCompare` to prevent timing attacks.
- Auth decisions are scoped per session — a client cannot vote on events it did not receive.
- Private key files generated by `make certs` should never be committed; add `certs/*.key` to `.gitignore`.

## Adding a new event type

The pipeline from kernel to client crosses four files. Using a hypothetical `ES_EVENT_TYPE_NOTIFY_CREATE` as an example:

### 1. `pkg/monitor/messages.go` — add constant + event struct

```go
// In the ESEventType block:
ESEventNotifyCreate ESEventType = 13

// New event-specific payload (omit if the event carries no extra fields):
type CreateEvent struct {
    Path string `json:"path"`
}

// In EventNotification, add the new field inside the oneof-equivalent block:
Create *CreateEvent `json:"create,omitempty"`
```

### 2. `api/monitor.proto` — sync the documentation schema

```proto
// In the ESEventType enum:
ES_EVENT_NOTIFY_CREATE = 13;

// In EventNotification:
CreateEvent create = 13;

message CreateEvent { string path = 1; }
```

### 3. `internal/sysext/bridge.cpp` — wire the C ↔ proto mapping

Three places in this file:

**`proto_to_es`** — proto int → ES SDK constant:
```cpp
case 13: return ES_EVENT_TYPE_NOTIFY_CREATE;
```

**`es_to_proto`** — ES SDK constant → proto int:
```cpp
case ES_EVENT_TYPE_NOTIFY_CREATE: return 13;
```

**`fill_data`** — extract event-specific C fields into `es_event_data_t`:
```cpp
case ES_EVENT_TYPE_NOTIFY_CREATE:
    if (msg->event.create.destination_type == ES_DESTINATION_TYPE_NEW_PATH) {
        const es_file_t *dir = msg->event.create.destination.new_path.dir;
        const es_string_token_t &fn = msg->event.create.destination.new_path.filename;
        if (dir && dir->path.data && fn.data)
            std::snprintf(d.file_path, ES_PATH_MAX, "%s/%s", dir->path.data, fn.data);
    }
    break;
```

If the event is an AUTH type, also add it to **`is_auth`**:
```cpp
case ES_EVENT_TYPE_AUTH_CREATE:
    return true;
```

### 4. `internal/eventbus/bus.go` — populate the gRPC notification

Add a case to `buildNotification`:

```go
case pb.ESEventNotifyCreate:
    n.Create = &pb.CreateEvent{Path: e.FilePath}
```

### 5. (Optional) `cmd/client/main.go` — display the new event in the sample client

```go
case n.Create != nil:
    args = append(args, "file", n.Create.Path)
```

That's all. The subscription plumbing (sysext subscribe/unsubscribe, eventbus ref-counting, aggregator) is generic and requires no changes.

## Development

```bash
# Run all tests (non-CGo packages; runs on any platform)
go test ./internal/eventbus/... ./internal/authagg/... ./internal/controller/... ./internal/grpc/... ./pkg/monitor/...

# Race detector (recommended before merging)
go test -race ./internal/eventbus/... ./internal/authagg/... ./internal/controller/...

# Full test suite (requires macOS + ES entitlement for the sysext package)
go test ./...

# Vet
go vet ./...
```

The `sysext` package requires CGo and the Endpoint Security framework (macOS only). All other packages (`eventbus`, `authagg`, `certpin`, `controller`, `grpc`, `monitor`) have no CGo dependency and can be tested on any platform.
