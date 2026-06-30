-- read_sensor.lua — deterministic sensor read for cap_automation.
-- args: { pin = <int>, metric = "temperature"|"humidity", sensor_type = "dht11"|"dht21"|"dht22" }
-- prints: {"ok":true,"value":<number>}  or  {"ok":false,"err":"<reason>"}
local environmental_sensor = require("environmental_sensor")
local json = require("json")

local a = type(args) == "table" and args or {}

local function emit(t)
    print(json.encode(t))
end

if type(a.pin) ~= "number" then
    emit({ ok = false, err = "missing pin" })
    return
end

local opts = {
    type = "dht",
    pin = a.pin,
    sensor_type = a.sensor_type or "dht22",
}

local ok, sensor = pcall(environmental_sensor.new, opts)
if not ok or not sensor then
    emit({ ok = false, err = "open: " .. tostring(sensor) })
    return
end

local metric = a.metric or "temperature"
local reader = (metric == "humidity") and sensor.read_humidity or sensor.read_temperature

local read_ok, value = pcall(reader, sensor)
if sensor.close then
    pcall(sensor.close, sensor)
end

if not read_ok or type(value) ~= "number" then
    emit({ ok = false, err = "read: " .. tostring(value) })
    return
end

emit({ ok = true, value = value })
