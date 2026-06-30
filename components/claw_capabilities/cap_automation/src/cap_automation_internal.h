/*
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "cap_automation.h"
#include "cJSON.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CAP_AUTOMATION_DEFAULT_TICK_MS     5000
#define CAP_AUTOMATION_DEFAULT_STACK       6144
#define CAP_AUTOMATION_DEFAULT_PRIORITY    5
#define CAP_AUTOMATION_DEFAULT_LUA_TIMEOUT 4000
#define CAP_AUTOMATION_PATH_BUF_LEN        224
#define CAP_AUTOMATION_RULES_VERSION       2

/* In-memory slot: the persisted rule plus its volatile runtime state. */
typedef struct {
    bool occupied;
    cap_automation_rule_t rule;
    cap_automation_rule_state_t state;
    bool last_value_valid;
    float last_value;
    esp_err_t last_error;
    int64_t last_eval_ms;
    int64_t last_action_ms;
} cap_automation_entry_t;

typedef struct {
    bool initialized;
    bool started;
    bool stop_requested;
    SemaphoreHandle_t mutex;
    TaskHandle_t task_handle;
    cap_automation_config_t config;
    char rules_path[CAP_AUTOMATION_PATH_BUF_LEN];
    char read_sensor_script[CAP_AUTOMATION_PATH_BUF_LEN];
    char read_pin_script[CAP_AUTOMATION_PATH_BUF_LEN];
    char set_gpio_script[CAP_AUTOMATION_PATH_BUF_LEN];
    cap_automation_entry_t *entries;
    size_t max_rules;
    size_t rule_count;
} cap_automation_runtime_t;

extern cap_automation_runtime_t s_cap_automation;

int64_t cap_automation_now_ms(void);

/* --- operator helpers (shared by store + engine) --- */
bool cap_automation_op_from_string(const char *s, cap_automation_op_t *out);
const char *cap_automation_op_to_string(cap_automation_op_t op);

/* --- trigger-type helpers (shared by store + engine) --- */
bool cap_automation_trigger_from_string(const char *s, cap_automation_trigger_type_t *out);
const char *cap_automation_trigger_to_string(cap_automation_trigger_type_t t);

/* --- store (cap_automation_store.c) --- */

/* Parse one rule object. Returns ESP_OK and fills *rule on success; on a shape
 * error returns ESP_ERR_INVALID_ARG and fills err_msg. */
esp_err_t cap_automation_parse_rule_json(const cJSON *obj,
                                         cap_automation_rule_t *rule,
                                         char *err_msg, size_t err_size);

/* Load rules.json into rules[]. A missing file yields zero rules (not an error).
 * Malformed individual rules are skipped with a warning. */
esp_err_t cap_automation_load_rules(const char *path,
                                    cap_automation_rule_t *rules,
                                    size_t max_rules,
                                    size_t *out_count);

/* Persist the occupied entries to rules.json (best-effort dir create). */
esp_err_t cap_automation_save_rules(const char *path,
                                    const cap_automation_entry_t *entries,
                                    size_t entry_count);

/* Serialize one rule's definition fields into an existing cJSON object. */
void cap_automation_rule_to_json(const cap_automation_rule_t *rule, cJSON *obj);

#ifdef __cplusplus
}
#endif
