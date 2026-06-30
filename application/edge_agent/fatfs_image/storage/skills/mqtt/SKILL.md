---
{
  "name": "mqtt",
  "description": "Use the device MQTT client from Lua: publish to a topic, subscribe and receive messages, and report connection status. Broker and credentials are configured by the human via the web UI, never by this skill.",
  "metadata": {
    "cap_groups": [
      "cap_lua"
    ],
    "manage_mode": "readonly"
  }
}
---

# MQTT Skill (lua_module_mqtt)

This skill lets an Agent **use** the MQTT client on ESP-Claw via Lua scripts. It
wraps the ESP-IDF `esp-mqtt` client exposed by `lua_module_mqtt`.

This skill is **usage only**. It never configures the broker URL, username,
password, client id, TLS, or NVS storage. **The human sets the broker and
credentials through the device web UI (MQTT tab).** Every script calls
`mqtt.new()` with no broker/credential arguments, so the saved web configuration
is reused automatically.

---

## Security: the `claw/` namespace is blocked

The `claw/` topic space is reserved for the **secure mesh**. Mesh messages there
are signed and end-to-end encrypted (ECDSA P-256 + AES-256-GCM). Publishing or
subscribing to `claw/` with the **raw** MQTT client would bypass that signing
and encryption, so this skill **must refuse** any operation that touches the
`claw/` space. Two distinct rules enforce this:

1. **Publish** (literal topic, no wildcards): reject when
   `topic:sub(1, 5) == "claw/"`.
2. **Subscribe / unsubscribe** (filters may contain wildcards that capture
   `claw/` without naming it): split the filter on `/`, look at the first
   segment, and reject when it is `"claw"`, `"+"`, or `"#"`.
   - `claw/#`, `claw/announce` → first segment `claw` → blocked.
   - `#` → matches every topic, including `claw/...` → blocked.
   - `+/announce` → `+` matches one level, so it captures `claw/announce` →
     blocked.

Any other topic (`homeassistant/...`, `sensors/+/temp`, `casa/esp32/cmd`, ...)
is allowed. The guard functions are inlined in every script below.

---

## Actions

### 1. Publish — `scripts/mqtt_publish.lua`

Publishes one payload to a topic, then disconnects. Edit the `CONFIG` table
(topic, payload, qos, retain) at the top of the script before running. The
`claw/` publish guard rejects reserved topics.

```text
lua --run --path builtin/skills/mqtt/scripts/mqtt_publish.lua
```

### 2. Subscribe / receive — `scripts/mqtt_subscribe.lua`

Subscribes to a topic filter, registers a callback with `on(topic, fn)`, and
loops `dispatch()` to deliver inbound messages. Edit the `CONFIG` table (topic
filter, qos, run time) at the top. The `claw/` subscribe guard rejects reserved
filters. Hot-unsubscribe (stop receiving without disconnecting) is documented
inside the script itself.

```text
lua --run --path builtin/skills/mqtt/scripts/mqtt_subscribe.lua
```

### 3. Status — `scripts/mqtt_status.lua`

Connects with a timeout and prints **only** whether the client is connected
(`yes` / `no`). It never prints the broker, username, password, or any other
credential. Also serves as a reconnect probe.

```text
lua --run --path builtin/skills/mqtt/scripts/mqtt_status.lua
```

---

## Module API (used by these scripts)

`local mqtt = require("mqtt")` then:

- `mqtt.new()` → client, reusing the web-configured broker and credentials.
- `client:connect(timeout_ms)` → `true` connected, `false` timeout.
- `client:disconnect()` / `client:close()` → tear down.
- `client:is_connected()` → boolean.
- `client:publish(topic, payload, qos, retain)` → message id.
- `client:subscribe(topic, qos)` / `client:unsubscribe(topic)` → message id.
- `client:on(topic, fn)` / `client:off([topic])` / `client:dispatch()` →
  callback receive model. `dispatch()` runs callbacks on the calling Lua task.
- `client:poll(timeout_ms)` → `{ topic, payload }` or `nil` (pull model). Use
  `poll` **or** `on`+`dispatch` on a client, not both — they share one queue.

Topic wildcards: `+` matches one level, `#` matches the remaining levels and
must be last.

---

## Rules for the Agent

- Never set or print broker URL, credentials, or NVS config — that is the
  human's job via the web UI.
- Status reports connected `yes` / `no` only; never expose credentials.
- Always apply the `claw/` guards; never publish or subscribe under `claw/`.
- These scripts only **use** the existing C module; do not modify it.
