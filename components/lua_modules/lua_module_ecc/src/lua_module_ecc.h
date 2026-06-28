/*
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "lua.h"
#include "esp_err.h"

/**
 * Open the `ecc` Lua module table and push it onto the Lua stack.
 * Called automatically by cap_lua when the module is required.
 */
int luaopen_ecc(lua_State *L);

/**
 * Register the `ecc` module with the cap_lua runtime.
 * Must be called once during app startup, typically from app_lua_modules.c.
 * Also auto-initialises the device identity (load from NVS or generate).
 */
esp_err_t lua_module_ecc_register(void);

/**
 * Idempotent: loads the device identity from NVS or generates and persists a
 * new P-256 key pair. Safe to call from C without the Lua runtime being ready.
 */
esp_err_t lua_module_ecc_ensure_identity(void);

/**
 * Copy the cached node_id (64-char hex + NUL) into buf.
 * buf_len must be >= 65.  Returns ESP_ERR_INVALID_STATE when the identity has
 * not been loaded yet.
 */
esp_err_t lua_module_ecc_get_node_id(char *buf, size_t buf_len);

/**
 * Copy the cached public key (130-char hex + NUL) into buf.
 * buf_len must be >= 131.  Returns ESP_ERR_INVALID_STATE when the identity has
 * not been loaded yet.
 */
esp_err_t lua_module_ecc_get_public_key(char *buf, size_t buf_len);

/**
 * Sign a message with the device private key (C API, mirrors ecc.sign).
 *
 * Signs SHA-256(msg) with ECDSA P-256 and writes the DER-encoded signature as a
 * hex string (NUL-terminated) into sig_hex_out. sig_hex_cap must be >= 161
 * (80-byte DER max * 2 + 1). The private key is loaded from NVS, used and zeroed
 * internally; it never leaves the device.
 *
 * Returns ESP_ERR_INVALID_STATE when the identity is not loaded, ESP_ERR_NO_MEM
 * on allocation failure, ESP_FAIL on a crypto error, or ESP_OK on success.
 */
esp_err_t lua_module_ecc_sign(const uint8_t *msg, size_t msg_len,
                              char *sig_hex_out, size_t sig_hex_cap);

/**
 * Verify a signature over a message with a given public key (C API, mirrors
 * ecc.verify).
 *
 *   sig_hex    : DER-encoded ECDSA P-256 signature hex (output of *_sign).
 *   pubkey_hex : 130-char hex of an uncompressed P-256 key.
 *
 * Sets *out_valid to true only when the signature is valid. Returns ESP_OK when
 * verification ran (regardless of the result) or ESP_ERR_INVALID_ARG when an
 * input is malformed (in which case *out_valid is set to false).
 */
esp_err_t lua_module_ecc_verify(const uint8_t *msg, size_t msg_len,
                                const char *sig_hex, const char *pubkey_hex,
                                bool *out_valid);

/**
 * Compute the raw ECDH shared secret between this device's private key and a
 * peer's public key (C API; no Lua surface).
 *
 *   peer_pubkey_hex : 130-char hex of the peer's uncompressed P-256 key.
 *   out_secret      : receives the 32-byte X coordinate of d_local · Q_peer.
 *   out_cap         : must be >= 32.
 *
 * The local private key is loaded from NVS, used and zeroed internally; it never
 * leaves the device. The result is a shared secret, NOT a key: callers must run
 * it through a KDF (e.g. HKDF) before use. Both peers derive the identical
 * secret (d_A·Q_B == d_B·Q_A).
 *
 * Returns ESP_ERR_INVALID_STATE when the identity is not loaded,
 * ESP_ERR_INVALID_ARG on malformed input, ESP_ERR_NO_MEM on allocation failure,
 * ESP_FAIL on a crypto error, or ESP_OK on success.
 */
esp_err_t lua_module_ecc_ecdh(const char *peer_pubkey_hex,
                              uint8_t *out_secret, size_t out_cap);
