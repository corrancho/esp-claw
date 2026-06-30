-- ──────────────────────────────────────────────────────────────
-- MQTT subscribe + receive (usage only).
--
-- Subscribes to a topic filter, registers a callback, and loops dispatch() so
-- inbound messages are delivered on the Lua task. The broker URL and
-- credentials are NOT set here: mqtt.new() with no arguments reuses the broker
-- and credentials configured by the human in the device web UI (MQTT tab).
--
-- Usage:
--   lua --run --path builtin/skills/mqtt/scripts/mqtt_subscribe.lua
--
-- Edit CONFIG below before running.
--
-- ── Hot unsubscribe (stop receiving without disconnecting) ──────
-- To stop receiving a filter while keeping the connection open, call BOTH of
-- the following on the live client (e.g. from another part of your loop):
--
--     assert_sub_allowed(filter)      -- same guard as subscribe
--     client:unsubscribe(filter)      -- tell the broker to stop delivering
--     client:off(filter)              -- drop the local callback
--
-- unsubscribe takes the SAME wildcard guard as subscribe, because an
-- unsubscribe filter can also name or capture the reserved 'claw/' namespace.
-- Do not tear the client down for a hot unsubscribe; only disconnect when you
-- are done receiving entirely.
-- ──────────────────────────────────────────────────────────────

-- 1. Configuration (no broker / credential fields — those come from the web UI)
local CONFIG = {
  topic              = "casa/esp32/cmd",  -- topic filter (may use + and #)
  qos                = 1,                  -- 0 | 1 | 2
  connect_timeout_ms = 10000,
  dispatch_ms        = 100,               -- delay between dispatch() drains
  run_seconds        = 0,                 -- 0 = run forever (until stop signal)
}

-- 2. Requires
local mqtt = require("mqtt")
local delay = require("delay")

-- 3. Security guard: the 'claw/' namespace is reserved for the secure mesh.
--    Subscribe/unsubscribe filters may contain wildcards that capture 'claw/'
--    without naming it, so inspect the FIRST filter segment:
--      "claw" -> claw/... ;  "+" -> +/x captures claw/x ;  "#" -> matches all.
local function assert_sub_allowed(filter)
  local first = filter:match("^([^/]*)")
  if first == "claw" or first == "+" or first == "#" then
    error("mqtt_subscribe: blocked filter '" .. filter
      .. "' — it could capture the reserved 'claw/' secure-mesh namespace")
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
  assert_sub_allowed(CONFIG.topic)

  client = mqtt.new()  -- reuse web-configured broker + credentials

  if not client:connect(CONFIG.connect_timeout_ms) then
    error("mqtt_subscribe: broker connect timed out")
  end
  print("[mqtt_subscribe] connected")

  client:subscribe(CONFIG.topic, CONFIG.qos)
  print("[mqtt_subscribe] subscribed " .. CONFIG.topic)

  client:on(CONFIG.topic, function(msg)
    print("[mqtt_subscribe] rx topic=" .. msg.topic .. " payload=" .. msg.payload)
  end)

  -- Service loop: dispatch() drains the queue and fires matching callbacks.
  local deadline = nil
  if CONFIG.run_seconds > 0 then
    deadline = os.time() + CONFIG.run_seconds
  end
  while true do
    client:dispatch()
    if deadline and os.time() >= deadline then
      print("[mqtt_subscribe] run_seconds elapsed, stopping")
      break
    end
    delay.delay_ms(CONFIG.dispatch_ms)
  end
end

-- 7. Epilogue
local ok, err = xpcall(run, debug.traceback)
cleanup()
if not ok then error(err) end
