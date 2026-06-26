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
 */
esp_err_t lua_module_ecc_register(void);
