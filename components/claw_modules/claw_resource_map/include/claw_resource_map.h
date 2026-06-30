/*
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>

#include "cJSON.h"
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Maximum length of a resource name, including the NUL terminator. */
#define CLAW_RESOURCE_NAME_MAX 32

/* Maximum number of user resources in the map. */
#define CLAW_RESOURCE_MAP_MAX 32

/* Maximum number of user-declared manually reserved pins. */
#define CLAW_RESOURCE_RESERVED_MAX 64

/*
 * Resource type table.
 *
 * This is the set of types the firmware already supports. Adding a new type is
 * a single new enum value plus one row in the table in claw_resource_map.c; no
 * other code needs to change. Keep CLAW_RES_TYPE_COUNT last.
 */
typedef enum {
    CLAW_RES_TYPE_GPIO_IN = 0,
    CLAW_RES_TYPE_GPIO_OUT,
    CLAW_RES_TYPE_RELAY,
    CLAW_RES_TYPE_LED,
    CLAW_RES_TYPE_LED_STRIP,
    CLAW_RES_TYPE_PWM,
    CLAW_RES_TYPE_BUTTON,
    CLAW_RES_TYPE_DHT11,
    CLAW_RES_TYPE_DHT21,
    CLAW_RES_TYPE_DHT22,
    CLAW_RES_TYPE_BME690,
    CLAW_RES_TYPE_COUNT,
} claw_resource_type_t;

/* One user resource: a name bound to a type and a board pin. */
typedef struct {
    char name[CLAW_RESOURCE_NAME_MAX];
    claw_resource_type_t type;
    int pin;
} claw_resource_t;

/*
 * Load the resource map from the DATA root into memory. Safe to call once at
 * boot. A missing file is treated as an empty map (not an error). This does NOT
 * initialize any hardware; it only loads and validates the map.
 */
esp_err_t claw_resource_map_init(void);

/* Re-read the map file from storage into memory. */
esp_err_t claw_resource_map_reload(void);

/* Number of user resources currently loaded. */
int claw_resource_map_count(void);

/* Fetch a resource by 0-based index. */
esp_err_t claw_resource_map_get_by_index(int index, claw_resource_t *out);

/* Resolve a resource name to its pin and type (the future automation engine). */
esp_err_t claw_resource_map_get_by_name(const char *name, claw_resource_t *out);

/*
 * Whether a pin must NOT be assignable by the user. A pin is blocked when it is
 * reserved by the active board (factory) OR listed in the user's manual reserved
 * list. When blocked and reason is non-NULL, *reason points to a short static or
 * owner string describing why.
 */
bool claw_resource_map_pin_is_blocked(int pin, const char **reason);

/* --- Type table helpers (used by the web layer to avoid duplicating the list) --- */
int claw_resource_type_count(void);
const char *claw_resource_type_key(claw_resource_type_t type);
const char *claw_resource_type_label(claw_resource_type_t type);
bool claw_resource_type_from_key(const char *key, claw_resource_type_t *out);

/* --- Factory reserved pins (build-time generated from the active board YAML) --- */
const int *claw_resource_map_factory_reserved(int *count);
/* Owner peripheral name for a factory-reserved pin, or NULL if not reserved. */
const char *claw_resource_map_factory_reserved_owner(int pin);

/* --- User manual reserved pins (from the map file) --- */
const int *claw_resource_map_manual_reserved(int *count);

/*
 * Build the full map as a cJSON object for the web layer:
 *   { resources:[{name,type,pin}], reserved_pins:[int],
 *     factory_reserved:[{pin,owner}], types:[{key,label}] }
 * Caller owns the returned object and must cJSON_Delete it.
 */
esp_err_t claw_resource_map_build_json(cJSON **out_root);

/*
 * Validate, persist and reload a candidate map provided as a parsed cJSON object
 * with "resources" and optional "reserved_pins". On a validation failure this
 * returns ESP_ERR_INVALID_ARG and fills err_msg with a human-readable reason
 * (the conflicting pin/name). The on-disk map and RAM cache are left unchanged
 * on any failure.
 */
esp_err_t claw_resource_map_apply_json(const cJSON *root, char *err_msg, size_t err_size);

#ifdef __cplusplus
}
#endif
