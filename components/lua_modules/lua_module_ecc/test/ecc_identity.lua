-- test/ecc_identity.lua
-- Verifies Layer-1 ECC identity: generation, persistence, sign, and verify.
-- Run once to generate, then again to confirm loading from NVS.

local ecc = require("ecc")

-- 1. ensure_identity: generates or loads from NVS
local node_id, err = ecc.ensure_identity()
assert(node_id ~= nil, "ensure_identity failed: " .. tostring(err))
assert(type(node_id) == "string" and #node_id == 64,
    "node_id must be 64 hex chars, got " .. #node_id)
print("node_id:    " .. node_id)

-- 2. Idempotent: second call must return the same node_id
local node_id2 = ecc.ensure_identity()
assert(node_id == node_id2, "ensure_identity is not idempotent")
print("idempotent: OK")

-- 3. get_node_id matches
local node_id3 = ecc.get_node_id()
assert(node_id == node_id3, "get_node_id mismatch")

-- 4. get_public_key returns 130-char hex (uncompressed P-256: 04||x||y)
local pub = ecc.get_public_key()
assert(type(pub) == "string" and #pub == 130,
    "public key must be 130 hex chars, got " .. tostring(pub and #pub))
assert(pub:sub(1, 2) == "04", "uncompressed key must start with '04'")
print("public key: " .. pub:sub(1, 20) .. "...")

-- 5. sign a test message
local message = "hello esp-claw"
local sig, serr = ecc.sign(message)
assert(sig ~= nil, "sign failed: " .. tostring(serr))
assert(type(sig) == "string" and #sig > 0 and #sig % 2 == 0,
    "signature must be non-empty even-length hex")
print("signature:  " .. sig:sub(1, 20) .. "... (" .. #sig // 2 .. " bytes DER)")

-- 6. verify with correct key and signature -> true
local ok = ecc.verify(message, sig, pub)
assert(ok == true, "verify with correct inputs should return true")
print("verify OK:  " .. tostring(ok))

-- 7. verify with tampered signature -> false
local mid = math.max(2, #sig // 2)
mid = mid - (mid % 2)  -- keep even offset
local orig_byte = sig:sub(mid + 1, mid + 2)
local flip_byte = (orig_byte == "ff") and "00" or "ff"
local sig_bad = sig:sub(1, mid) .. flip_byte .. sig:sub(mid + 3)
local ok_bad = ecc.verify(message, sig_bad, pub)
assert(ok_bad == false, "verify with tampered sig should return false")
print("verify BAD: " .. tostring(ok_bad))

-- 8. verify with wrong message -> false
local ok_wrong_msg = ecc.verify("wrong message", sig, pub)
assert(ok_wrong_msg == false, "verify with wrong message should return false")
print("verify wrong msg: " .. tostring(ok_wrong_msg))

print("\nAll ECC identity tests passed!")
