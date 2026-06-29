-- set_gpio.lua — deterministic GPIO output for cap_automation.
-- args: { pin = <int>, level = true|false }
-- prints: {"ok":true,"pin":<int>,"level":<0|1>}  or  {"ok":false,"err":"<reason>"}
local gpio = require("gpio")
local json = require("json")

local a = type(args) == "table" and args or {}

local function emit(t)
    print(json.encode(t))
end

if type(a.pin) ~= "number" then
    emit({ ok = false, err = "missing pin" })
    return
end

-- a.level is a boolean from the engine; map to a 0/1 line level.
local level = (a.level == true) and 1 or 0

local ok, err = pcall(function()
    gpio.set_direction(a.pin, "output")
    gpio.set_level(a.pin, level)
end)

if not ok then
    emit({ ok = false, err = tostring(err) })
    return
end

emit({ ok = true, pin = a.pin, level = level })
