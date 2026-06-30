-- ──────────────────────────────────────────────────────────────
-- MQTT publish (usage only).
--
-- Publishes one payload to a topic, then disconnects. The broker URL and
-- credentials are NOT set here: mqtt.new() with no arguments reuses the broker
-- and credentials configured by the human in the device web UI (MQTT tab).
--
-- Usage:
--   lua --run --path builtin/skills/mqtt/scripts/mqtt_publish.lua
--
-- Edit CONFIG below before running.
-- ──────────────────────────────────────────────────────────────

-- 1. Configuration (no broker / credential fields — those come from the web UI)
local CONFIG = {
  topic              = "casa/esp32/estado",  -- destination topic (no wildcards)
  payload            = '{"led":"rojo"}',     -- message body
  qos                = 1,                     -- 0 | 1 | 2
  retain             = false,                 -- broker retains last message
  connect_timeout_ms = 10000,
}

-- 2. Requires
local mqtt = require("mqtt")

-- 3. Security guard: the 'claw/' namespace is reserved for the secure mesh.
--    Publishing raw MQTT there would bypass the mesh signature/encryption.
--    Publish uses a literal topic (no wildcards): reject any 'claw/' prefix.
local function assert_pub_allowed(topic)
  if topic:sub(1, 5) == "claw/" then
    error("mqtt_publish: blocked topic '" .. topic
      .. "' — the 'claw/' namespace is reserved for the secure mesh")
  end
end

-- 4. Module-local state
local client = nil

-- 5. Cleanup
local function cleanup()
  if client then
    pcall(client.disconnect, client)
    pcall(client.close, client)
    client = nil
  end
end

-- 6. Run
local function run()
  assert_pub_allowed(CONFIG.topic)

  client = mqtt.new()  -- reuse web-configured broker + credentials

  if not client:connect(CONFIG.connect_timeout_ms) then
    error("mqtt_publish: broker connect timed out")
  end
  print("[mqtt_publish] connected")

  local msg_id = client:publish(CONFIG.topic, CONFIG.payload, CONFIG.qos, CONFIG.retain)
  print("[mqtt_publish] published topic=" .. CONFIG.topic
    .. " id=" .. tostring(msg_id))
end

-- 7. Epilogue
local ok, err = xpcall(run, debug.traceback)
cleanup()
if not ok then error(err) end
