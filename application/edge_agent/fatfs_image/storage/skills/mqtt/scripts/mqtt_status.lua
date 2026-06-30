-- ──────────────────────────────────────────────────────────────
-- MQTT status (usage only).
--
-- Connects with a timeout and prints ONLY whether the client is connected
-- (yes / no). It deliberately never prints the broker URL, username, password,
-- or any other credential. The broker and credentials come from the device web
-- UI (MQTT tab); mqtt.new() with no arguments reuses them.
--
-- Doubles as a reconnect probe: running it re-establishes the connection.
--
-- Usage:
--   lua --run --path builtin/skills/mqtt/scripts/mqtt_status.lua
--
-- Edit CONFIG below before running.
-- ──────────────────────────────────────────────────────────────

-- 1. Configuration (no broker / credential fields — those come from the web UI)
local CONFIG = {
  connect_timeout_ms = 10000,
}

-- 2. Requires
local mqtt = require("mqtt")

-- 3. Module-local state
local client = nil

-- 4. Cleanup
local function cleanup()
  if client then
    pcall(client.disconnect, client)
    pcall(client.close, client)
    client = nil
  end
end

-- 5. Run
local function run()
  client = mqtt.new()  -- reuse web-configured broker + credentials

  client:connect(CONFIG.connect_timeout_ms)

  -- Print connection state only. No broker, user, or credential is shown.
  local connected = client:is_connected()
  print("[mqtt_status] connected=" .. (connected and "yes" or "no"))
end

-- 6. Epilogue
local ok, err = xpcall(run, debug.traceback)
cleanup()
if not ok then error(err) end
