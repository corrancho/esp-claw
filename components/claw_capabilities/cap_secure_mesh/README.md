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

## Inspection

Console command `mesh`:

```
mesh --self    # node_id, connected?, peer count
mesh --list    # known peers with last-seen age
```

## Build wiring

Gated by `CONFIG_APP_CLAW_CAP_SECURE_MESH` (Kconfig `select`s the ECC module so
its C API is always in the build). Pulled in by `app_claw`'s manifest; `init`/`start`
are called from `app_claw.c`; the console command is registered in `app_claw_cli.c`.

## Deferred to Layer 2B / 3

- **2B:** on-demand public-key request/reply, personal-mailbox message handling,
  public-key cache with expiry, optional address-book persistence.
- **3:** message signing/verification and encryption (ECDSA / ECDH → AES-GCM).
