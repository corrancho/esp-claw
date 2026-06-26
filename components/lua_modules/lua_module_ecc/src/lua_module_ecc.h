/*
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once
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
