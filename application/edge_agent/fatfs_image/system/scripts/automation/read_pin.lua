-- read_pin.lua — deterministic digital-input read for cap_automation.
-- args: { pin = <int> }
-- prints: {"ok":true,"level":<0|1>}  or  {"ok":false,"err":"<reason>"}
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

local ok, level = pcall(function()
    gpio.set_direction(a.pin, "input")
    return gpio.get_level(a.pin)
end)

if not ok then
    emit({ ok = false, err = tostring(level) })
    return
end

-- normalise to 0/1; the engine reads {ok,level} and compares to the rule's level.
emit({ ok = true, level = (level ~= 0) and 1 or 0 })
