# lua_module_ecc — ECC identity (Layer 1)

Provides ECDSA P-256 (secp256r1) device identity for ESP-Claw agents. Uses the
ESP-IDF mbedTLS stack; no external dependencies.

## What this module does

- Generates a P-256 key pair on first boot and persists it to NVS.
- Derives a stable `node_id` (SHA-256 of the public key).
- Exposes sign and verify operations for agent-to-agent authentication.
- **Never** exposes the private key through the Lua API or logs.

## What this module does NOT do

Encryption (ECDH key exchange, AES payload encryption) is **Layer 2** and is not
implemented here.

## API

| Function | Arguments | Returns | Description |
|---|---|---|---|
| `ecc.ensure_identity()` | — | `node_id` (hex64) | Load identity from NVS; generate and save if absent. Idempotent. |
| `ecc.get_node_id()` | — | `node_id` or `nil` | Return cached node_id; `nil` if `ensure_identity` not called. |
| `ecc.get_public_key()` | — | hex130 or `nil` | Return 65-byte uncompressed public key as 130 hex chars. |
| `ecc.sign(message)` | `message` string | hex string or `nil, errmsg` | Sign SHA-256(message) with device private key. Returns DER signature as hex. |
| `ecc.verify(message, sig_hex, pub_key_hex)` | strings | `true` / `false` | Verify signature against a given public key. |

## Key formats

| Value | Format | Length |
|---|---|---|
| Public key | Uncompressed P-256: `04 \|\| x(32) \|\| y(32)` | 130 hex chars |
| Signature | DER-encoded ECDSA P-256 | variable, ≤72 bytes (≤144 hex chars) |
| node_id | SHA-256 of the 65-byte uncompressed public key | 64 hex chars |

**MQTT topic tip:** For topics like `claw/<node_id>/...` the full 64-char node_id
is verbose. Use the first 16 chars (8 bytes of entropy) as a short device address:
```lua
local id = ecc.get_node_id():sub(1, 16)
```

## NVS layout

Namespace: `ecc_id`

| Key | Type | Size | Content |
|---|---|---|---|
| `priv_raw` | blob | 32 bytes | Raw P-256 private scalar (big-endian) |
| `pub_raw` | blob | 65 bytes | Uncompressed P-256 public key |

## Enable

In `sdkconfig.defaults` or via `idf.py menuconfig` (App Claw Config → Lua modules):

```
CONFIG_APP_CLAW_LUA_MODULE_ECC=y
```

## Example

```lua
local ecc = require("ecc")

local node_id = ecc.ensure_identity()
print("I am: " .. node_id:sub(1, 16))

local pub = ecc.get_public_key()
local sig = ecc.sign("hello")
print(ecc.verify("hello", sig, pub))  -- true
```
