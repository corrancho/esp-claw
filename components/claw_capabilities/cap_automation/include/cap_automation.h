/*
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * cap_automation: a deterministic, C-only rule engine. Each rule watches one
 * sensor resource and drives one GPIO action with hysteresis. Rules persist to
 * the DATA root and auto-resume at boot. Sensor reads and GPIO writes are
 * delegated to the existing Lua modules (no drivers are reimplemented in C);
 * the LLM is never involved in evaluation.
 */

#define CAP_AUTOMATION_ID_LEN        24
#define CAP_AUTOMATION_NAME_LEN      40
#define CAP_AUTOMATION_RESOURCE_LEN  32   /* matches CLAW_RESOURCE_NAME_MAX */
#define CAP_AUTOMATION_METRIC_LEN    16
#define CAP_AUTOMATION_MAX_RULES     32

/* Comparison operator for the single condition of a rule. */
typedef enum {
    CAP_AUTOMATION_OP_GT = 0,   /* value >  threshold */
    CAP_AUTOMATION_OP_LT,       /* value <  threshold */
    CAP_AUTOMATION_OP_GTE,      /* value >= threshold */
    CAP_AUTOMATION_OP_LTE,      /* value <= threshold */
} cap_automation_op_t;

/* What makes a rule fire. Polled every tick (sensor + pin share the same loop
 * and the same latched state machine); MQTT triggers are out of scope here. */
typedef enum {
    CAP_AUTOMATION_TRIGGER_SENSOR = 0,  /* default; keeps Phase B JSON loading */
    CAP_AUTOMATION_TRIGGER_PIN,         /* digital input pin polled each tick */
} cap_automation_trigger_type_t;

/* Latched output state of a rule (the hysteresis state machine). */
typedef enum {
    CAP_AUTOMATION_STATE_IDLE = 0,   /* condition not met: action at !on_level */
    CAP_AUTOMATION_STATE_ACTIVE,     /* condition met: action at on_level */
} cap_automation_rule_state_t;

/* One automation rule: a single trigger plus a single GPIO action. */
typedef struct {
    char id[CAP_AUTOMATION_ID_LEN];           /* unique, stable identifier */
    char name[CAP_AUTOMATION_NAME_LEN];        /* human label */
    bool enabled;

    cap_automation_trigger_type_t trigger;     /* which condition block below applies */

    /* Trigger: sensor (used when trigger == SENSOR) */
    char sensor[CAP_AUTOMATION_RESOURCE_LEN];  /* resource-map name (a sensor type) */
    char metric[CAP_AUTOMATION_METRIC_LEN];    /* "temperature" | "humidity" */
    cap_automation_op_t op;
    float threshold;                           /* turn-on threshold */
    float hysteresis;                          /* >= 0; deadband margin */

    /* Trigger: pin (used when trigger == PIN) */
    char input[CAP_AUTOMATION_RESOURCE_LEN];   /* resource-map name (gpio_in/button) */
    bool input_active_level;                   /* line level that counts as "active" */

    /* Action */
    char action[CAP_AUTOMATION_RESOURCE_LEN];  /* resource-map name (an output type) */
    bool on_level;                             /* GPIO level when condition is active */
} cap_automation_rule_t;

/* Snapshot of one rule plus its live runtime state (for list/get). */
typedef struct {
    cap_automation_rule_t rule;
    cap_automation_rule_state_t state;
    bool last_value_valid;
    float last_value;
    esp_err_t last_error;
    int64_t last_eval_ms;
} cap_automation_snapshot_t;

typedef struct {
    const char *rules_path;     /* absolute path to rules.json on the DATA root */
    uint32_t tick_ms;           /* evaluation period (default 5000) */
    uint32_t max_rules;         /* default CAP_AUTOMATION_MAX_RULES */
    uint32_t task_stack_size;
    UBaseType_t task_priority;
    BaseType_t task_core;
    uint32_t lua_timeout_ms;    /* per Lua helper call (default 4000) */
} cap_automation_config_t;

/* Register the LLM/web-facing capability descriptors. Idempotent. */
esp_err_t cap_automation_register_group(void);

/* Load rules from disk into memory and prepare the runtime. Does not start the
 * evaluation task. Safe to call once at boot after the resource map is loaded. */
esp_err_t cap_automation_init(const cap_automation_config_t *config);

/* Start / stop the periodic evaluation task. */
esp_err_t cap_automation_start(void);
esp_err_t cap_automation_stop(void);

/* Re-read rules.json from disk, replacing the in-memory set. */
esp_err_t cap_automation_reload(void);

/* Validate a rule against the resource map and field rules. On failure returns
 * ESP_ERR_INVALID_ARG and fills err_msg (if provided). */
esp_err_t cap_automation_validate(const cap_automation_rule_t *rule,
                                  char *err_msg, size_t err_size);

/* Add (or replace, by id) a rule, then persist. Validates first. */
esp_err_t cap_automation_add(const cap_automation_rule_t *rule);

/* Remove a rule by id, then persist. */
esp_err_t cap_automation_remove(const char *id);

/* Enable / disable a rule by id, then persist. */
esp_err_t cap_automation_enable(const char *id, bool enabled);

/* Render all rules + runtime state as a JSON array string. */
esp_err_t cap_automation_list_json(char *buf, size_t size);

/* Render one rule + runtime state as a JSON object string. */
esp_err_t cap_automation_get_json(const char *id, char *buf, size_t size);

#ifdef __cplusplus
}
#endif
