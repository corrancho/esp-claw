# cap_secure_mesh — Secure mesh service (Layer 2A)

An always-on background service that keeps an ESP-Claw node present on the mesh.
It owns its **own** esp-mqtt client (independent of the Lua `mqtt` module), so the
listener stays alive regardless of whether any Lua script is running.

## Responsibilities (Layer 2A)

1. Connect to the MQTT broker and stay connected (esp-mqtt auto-reconnects).
2. Subscribe permanently to:
   - `claw/announce` — announces from every node.
   - `claw/node/<node_id>` — this node's personal mailbox.
3. Announce this node's identity on connect and every `announce_interval_ms`
   (default 60 s) by publishing to `claw/announce`.
4. Verify each incoming announce and record valid senders in an in-RAM address book.

## Topics

| Topic | Direction | Purpose |
|-------|-----------|---------|
| `claw/announce` | pub + sub | Identity announces, broadcast to all nodes |
| `claw/node/<node_id>` | sub | Personal mailbox (logged only in 2A; logic is 2B) |

## Announce format

Compact JSON (small on purpose — large MQTT payloads fragment and are dropped):

```json
{ "id": "<node_id_hex_64>", "pk": "<public_key_hex_130>", "ts": 1750000000 }
```

- `id` — 64 hex chars, `SHA-256` of the 65-byte uncompressed P-256 public key.
- `pk` — 130 hex chars, the uncompressed public key (`04 || X || Y`).
- `ts` — Unix seconds (`time()`), advisory.

## Announce verification

On every message to `claw/announce`:

1. Parse `id` and `pk`.
2. Decode `pk`, require the `0x04` uncompressed-point prefix and 65-byte length.
3. Compute `SHA-256(pk)` and require it to equal `id`. **Mismatch → drop + warn.**
4. Ignore our own announce (`id == self`).
5. Otherwise upsert the peer into the address book.

This binds a claimed `node_id` to its public key cheaply, without any signature.
The local identity comes from `lua_module_ecc` (Layer 1) via its C API
(`lua_module_ecc_get_node_id` / `_get_public_key` / `_ensure_identity`).

## Address book

Chained hash table in **PSRAM**, mutex-protected. Capacity is
`CONFIG_APP_CLAW_CAP_SECURE_MESH_MAX_PEERS` (default 1000). Each entry holds
`node_id`, `public_key` and `last_seen_ms`.

- **Buckets:** 256 chains. The bucket index is the first byte of the `node_id`
  hex string. `node_id` is a SHA-256 digest, so its leading byte is already
  uniformly distributed — no secondary hashing is applied.
- **Collisions:** resolved by chaining (singly-linked list per bucket).
- **Storage:** the bucket array and a pre-allocated pool of `max_peers` nodes are
  each allocated once from PSRAM (`MALLOC_CAP_SPIRAM`); nodes come off a free
  list, so there is no per-peer `malloc`. Without PSRAM (`CONFIG_SPIRAM`) `init`
  fails with `ESP_ERR_NO_MEM` and the service stays down.
- **Overflow:** the least-recently-seen peer is evicted and its slot reused.

RAM only in 2A (persistence is optional future work).

## Lifecycle

```c
cap_secure_mesh_init(&(cap_secure_mesh_config_t){
    .broker_uri = "mqtt://host:1883",   // empty -> service stays idle
    .username = ..., .password = ..., .client_id = ...,
    .announce_interval_ms = 60000,
    .max_peers = 32,
});
cap_secure_mesh_start();   // connects, subscribes, spawns the announce task
```

- `init` — ensures the ECC identity, caches `node_id`/`public_key`, builds the
  mailbox topic, allocates the address book. No network.
- `start` — `esp_mqtt_client_init/start`, registers the event handler, and creates
  the `secure_mesh` FreeRTOS task. RX is event-driven (esp-mqtt's own task);
  the announce task only handles periodic re-announce + prompt announce on connect.
- `stop` — stops the task and destroys the MQTT client.

When no `broker_uri` is configured, `start` logs a warning and returns `ESP_OK`
(the service is inert until a broker is set and the device reboots).

## Signed messaging (Layer 2B-core)

Node-to-node messages are **signed** (authenticity + integrity). The body travels
in **clear text** — encryption is Layer 3. Anti-replay by nonce is Layer
2B-hardening (the `nonce` is already present and signed so the format will not
change).

### Message format

Published to the recipient's mailbox `claw/node/<to_node_id>`:

```json
{
  "v": 1,
  "from": "<sender node_id, 64 hex>",
  "to":   "<recipient node_id, 64 hex>",
  "ts":   1234567890,
  "nonce": "<32 hex, 16 random bytes>",
  "body": "<clear-text string>",
  "sig":  "<ECDSA P-256 DER signature, hex>"
}
```

### Canonical signed string (exact)

The signature covers SHA-256 of this string, built identically by sender and
receiver from the typed fields, `|`-separated, in fixed order:

```
v|from|to|ts|nonce|body
```

`v` is numeric, `from`/`to` are 64-hex, `ts` numeric, `nonce` is hex; `body` is
**last**, so it may contain any character (including `|`) without shifting field
boundaries. The receiver reconstructs this string from the parsed JSON fields —
it never splits the canonical string — so the framing is unambiguous.

### Sending

`cap_secure_mesh_send(to_node_id, body)` (also `mesh send <to_node_id> <body>` on
the console): builds the envelope (`from` = self, `ts` = now, random `nonce`),
signs the canonical string with `lua_module_ecc_sign`, serialises with cJSON and
publishes to `claw/node/<to>`. The sender does not need to know the peer.

### Receiving (mailbox)

On a message to `claw/node/<self>`:

1. Parse JSON; require all fields and `v == 1`.
2. `to` must equal our node_id, else drop.
3. Look up `from` in the address book (`cap_secure_mesh_store_get_pubkey`). Unknown
   sender → warn + drop (we cannot verify without their public key).
4. Rebuild the canonical string and verify `sig` with `lua_module_ecc_verify` and
   the sender's public key. Invalid → warn + drop.
5. Check `ts` within ±300 s (skipped when the local clock is unset / no SNTP yet).
   Strict anti-replay is 2B-hardening.
6. Accept: log and record the conversation.

### Recent conversations

The last `CAP_SECURE_MESH_RECENT_MAX` (16) messages (in or out) are kept in a RAM
ring: `{ peer_node_id, dir, ts, preview }`. List them with
`cap_secure_mesh_recent_list()` — the future Mesh-page "recent conversations"
section will consume this. (The web list is not part of this layer.)

### ECC C API used

This layer relies on two functions added to `lua_module_ecc`'s **C** API:
`lua_module_ecc_sign` and `lua_module_ecc_verify`, which expose the module's
existing ECDSA crypto (the Lua `ecc.sign`/`ecc.verify` are now thin wrappers over
them). The private key never leaves the ECC module.

## Inspection

Console command `mesh`:

```
mesh --self                      # node_id, connected?, peer count
mesh --list                      # known peers with last-seen age
mesh send <to_node_id> <body>    # send a signed message to a peer
```

## Build wiring

Gated by `CONFIG_APP_CLAW_CAP_SECURE_MESH` (Kconfig `select`s the ECC module so
its C API is always in the build). Pulled in by `app_claw`'s manifest; `init`/`start`
are called from `app_claw.c`; the console command is registered in `app_claw_cli.c`.

## Deferred to later layers

- **2B-hardening:** anti-replay via the signed `nonce` (seen-nonce cache),
  on-demand public-key request/reply for unknown senders, public-key cache with
  expiry, optional address-book / conversation persistence.
- **3:** message encryption (ECDH → AES-GCM); the body is clear text until then.
