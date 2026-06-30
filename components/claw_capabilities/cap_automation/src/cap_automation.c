/*
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "cap_automation_internal.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cap_lua.h"
#include "claw_paths.h"
#include "claw_resource_map.h"
#include "claw_task.h"
#include "esp_check.h"
#include "esp_log.h"
#include "esp_timer.h"

#define TAG "cap_automation"

#define CAP_AUTOMATION_LUA_OUT_LEN  512
#define CAP_AUTOMATION_ARGS_LEN     192

#define READ_SENSOR_SCRIPT "scripts/automation/read_sensor.lua"
#define READ_PIN_SCRIPT    "scripts/automation/read_pin.lua"
#define SET_GPIO_SCRIPT    "scripts/automation/set_gpio.lua"

cap_automation_runtime_t s_cap_automation = {0};

int64_t cap_automation_now_ms(void)
{
    return esp_timer_get_time() / 1000;
}

static void cap_automation_lock(void)
{
    xSemaphoreTakeRecursive(s_cap_automation.mutex, portMAX_DELAY);
}

static void cap_automation_unlock(void)
{
    xSemaphoreGiveRecursive(s_cap_automation.mutex);
}

/* ------------------------------------------------------------------ */
/* Type mapping helpers                                                */
/* ------------------------------------------------------------------ */

/* Map a sensor resource type to the DHT backend key the Lua helper expects.
 * Phase B supports the DHT family only; BME690 (I2C) is out of scope here. */
static bool sensor_type_to_dht_key(claw_resource_type_t type, const char **out_key)
{
    switch (type) {
    case CLAW_RES_TYPE_DHT11: *out_key = "dht11"; return true;
    case CLAW_RES_TYPE_DHT21: *out_key = "dht21"; return true;
    case CLAW_RES_TYPE_DHT22: *out_key = "dht22"; return true;
    default: return false;
    }
}

/* Output-capable resource types a GPIO action may drive. */
static bool is_output_type(claw_resource_type_t type)
{
    return type == CLAW_RES_TYPE_GPIO_OUT ||
           type == CLAW_RES_TYPE_RELAY ||
           type == CLAW_RES_TYPE_LED;
}

/* Digital-input resource types a pin trigger may poll. */
static bool is_input_type(claw_resource_type_t type)
{
    return type == CLAW_RES_TYPE_GPIO_IN ||
           type == CLAW_RES_TYPE_BUTTON;
}

/* ------------------------------------------------------------------ */
/* Hysteresis state machine                                            */
/* ------------------------------------------------------------------ */

/*
 * Latched decision: cross the threshold to flip ON, then stay ON until the
 * value crosses back past threshold-+-hysteresis. This deadband stops the
 * output from chattering on sensor noise around the setpoint.
 */
static bool desired_active(cap_automation_op_t op, float v, float thr, float hyst,
                           bool currently_active)
{
    switch (op) {
    case CAP_AUTOMATION_OP_GT:
        return currently_active ? (v > thr - hyst) : (v > thr);
    case CAP_AUTOMATION_OP_GTE:
        return currently_active ? (v >= thr - hyst) : (v >= thr);
    case CAP_AUTOMATION_OP_LT:
        return currently_active ? (v < thr + hyst) : (v < thr);
    case CAP_AUTOMATION_OP_LTE:
        return currently_active ? (v <= thr + hyst) : (v <= thr);
    default:
        return currently_active;
    }
}

/* ------------------------------------------------------------------ */
/* Lua bridge                                                          */
/* ------------------------------------------------------------------ */

/* Parse the first JSON object found in the Lua print output. The runtime may
 * prepend log lines, so locate the first '{' before parsing. */
static cJSON *parse_lua_json(const char *output)
{
    if (!output) {
        return NULL;
    }
    const char *brace = strchr(output, '{');
    if (!brace) {
        return NULL;
    }
    return cJSON_Parse(brace);
}

/* Run a helper script with the given args JSON; return the parsed result object
 * (caller frees) or NULL on any failure. */
static cJSON *run_helper(const char *script_path, const char *args_json)
{
    char output[CAP_AUTOMATION_LUA_OUT_LEN] = {0};
    uint32_t timeout = s_cap_automation.config.lua_timeout_ms;

    esp_err_t err = cap_lua_run_script(script_path, args_json, timeout,
                                       output, sizeof(output));
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "lua %s failed: %s (%s)", script_path, esp_err_to_name(err), output);
        return NULL;
    }
    cJSON *result = parse_lua_json(output);
    if (!result) {
        ESP_LOGW(TAG, "lua %s returned unparsable output: %s", script_path, output);
    }
    return result;
}

/* Read one sensor value via the Lua helper. Returns ESP_OK and *out on success. */
static esp_err_t read_sensor_value(const cap_automation_rule_t *rule, float *out_value)
{
    claw_resource_t res;
    esp_err_t err = claw_resource_map_get_by_name(rule->sensor, &res);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "rule %s: sensor '%s' not in resource map", rule->id, rule->sensor);
        return ESP_ERR_NOT_FOUND;
    }
    const char *dht_key = NULL;
    if (!sensor_type_to_dht_key(res.type, &dht_key)) {
        ESP_LOGW(TAG, "rule %s: sensor '%s' type unsupported", rule->id, rule->sensor);
        return ESP_ERR_NOT_SUPPORTED;
    }

    char args[CAP_AUTOMATION_ARGS_LEN];
    snprintf(args, sizeof(args),
             "{\"pin\":%d,\"metric\":\"%s\",\"sensor_type\":\"%s\"}",
             res.pin, rule->metric, dht_key);

    cJSON *result = run_helper(s_cap_automation.read_sensor_script, args);
    if (!result) {
        return ESP_FAIL;
    }

    esp_err_t ret = ESP_FAIL;
    const cJSON *ok = cJSON_GetObjectItemCaseSensitive(result, "ok");
    const cJSON *value = cJSON_GetObjectItemCaseSensitive(result, "value");
    if (cJSON_IsTrue(ok) && cJSON_IsNumber(value)) {
        *out_value = (float)value->valuedouble;
        ret = ESP_OK;
    } else {
        const cJSON *e = cJSON_GetObjectItemCaseSensitive(result, "err");
        ESP_LOGW(TAG, "rule %s: sensor read failed: %s", rule->id,
                 cJSON_IsString(e) ? e->valuestring : "unknown");
    }
    cJSON_Delete(result);
    return ret;
}

/* Poll one digital-input resource via the Lua helper. Fills *out_level with the
 * line state (true = HIGH). Same per-call helper model as the sensor read. */
static esp_err_t read_pin_value(const cap_automation_rule_t *rule, bool *out_level)
{
    claw_resource_t res;
    esp_err_t err = claw_resource_map_get_by_name(rule->input, &res);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "rule %s: input '%s' not in resource map", rule->id, rule->input);
        return ESP_ERR_NOT_FOUND;
    }
    if (!is_input_type(res.type)) {
        ESP_LOGW(TAG, "rule %s: input '%s' is not an input type", rule->id, rule->input);
        return ESP_ERR_NOT_SUPPORTED;
    }

    char args[CAP_AUTOMATION_ARGS_LEN];
    snprintf(args, sizeof(args), "{\"pin\":%d}", res.pin);

    cJSON *result = run_helper(s_cap_automation.read_pin_script, args);
    if (!result) {
        return ESP_FAIL;
    }

    esp_err_t ret = ESP_FAIL;
    const cJSON *ok = cJSON_GetObjectItemCaseSensitive(result, "ok");
    const cJSON *level = cJSON_GetObjectItemCaseSensitive(result, "level");
    if (cJSON_IsTrue(ok) && cJSON_IsNumber(level)) {
        *out_level = (level->valuedouble != 0.0);
        ret = ESP_OK;
    } else {
        const cJSON *e = cJSON_GetObjectItemCaseSensitive(result, "err");
        ESP_LOGW(TAG, "rule %s: pin read failed: %s", rule->id,
                 cJSON_IsString(e) ? e->valuestring : "unknown");
    }
    cJSON_Delete(result);
    return ret;
}

/* Drive one GPIO action resource to the given level via the Lua helper. */
static esp_err_t write_action_level(const cap_automation_rule_t *rule, bool level)
{
    claw_resource_t res;
    esp_err_t err = claw_resource_map_get_by_name(rule->action, &res);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "rule %s: action '%s' not in resource map", rule->id, rule->action);
        return ESP_ERR_NOT_FOUND;
    }
    if (!is_output_type(res.type)) {
        ESP_LOGW(TAG, "rule %s: action '%s' is not an output type", rule->id, rule->action);
        return ESP_ERR_NOT_SUPPORTED;
    }

    char args[CAP_AUTOMATION_ARGS_LEN];
    snprintf(args, sizeof(args), "{\"pin\":%d,\"level\":%s}",
             res.pin, level ? "true" : "false");

    cJSON *result = run_helper(s_cap_automation.set_gpio_script, args);
    if (!result) {
        return ESP_FAIL;
    }
    esp_err_t ret = ESP_FAIL;
    const cJSON *ok = cJSON_GetObjectItemCaseSensitive(result, "ok");
    if (cJSON_IsTrue(ok)) {
        ret = ESP_OK;
    } else {
        const cJSON *e = cJSON_GetObjectItemCaseSensitive(result, "err");
        ESP_LOGW(TAG, "rule %s: gpio write failed: %s", rule->id,
                 cJSON_IsString(e) ? e->valuestring : "unknown");
    }
    cJSON_Delete(result);
    return ret;
}

/* ------------------------------------------------------------------ */
/* Evaluation                                                          */
/* ------------------------------------------------------------------ */

/* Write a single rule's runtime result back into its slot (matched by id, since
 * the slot may have changed while the lock was released to run Lua). */
static void commit_result(const char *id, bool value_valid, float value,
                          bool state_changed, cap_automation_rule_state_t new_state,
                          bool action_applied, esp_err_t last_error, int64_t now_ms)
{
    cap_automation_lock();
    for (size_t i = 0; i < s_cap_automation.max_rules; i++) {
        cap_automation_entry_t *e = &s_cap_automation.entries[i];
        if (!e->occupied || strcmp(e->rule.id, id) != 0) {
            continue;
        }
        e->last_eval_ms = now_ms;
        e->last_error = last_error;
        if (value_valid) {
            e->last_value = value;
            e->last_value_valid = true;
        }
        if (state_changed) {
            e->state = new_state;
        }
        if (action_applied) {
            e->last_action_ms = now_ms;
        }
        break;
    }
    cap_automation_unlock();
}

/* Read the rule's trigger source and decide whether it is "active" this tick.
 * Sensor: threshold with hysteresis. Pin: digital level vs the configured
 * active level (no deadband). *out_value is a representative number for the
 * snapshot/log (the sensor reading, or 0/1 for a pin). */
static esp_err_t rule_compute_active(const cap_automation_rule_t *rule,
                                     cap_automation_rule_state_t cur_state,
                                     bool *out_active, float *out_value)
{
    if (rule->trigger == CAP_AUTOMATION_TRIGGER_PIN) {
        bool level = false;
        esp_err_t err = read_pin_value(rule, &level);
        if (err != ESP_OK) {
            return err;
        }
        *out_value = level ? 1.0f : 0.0f;
        *out_active = (level == rule->input_active_level);
        return ESP_OK;
    }

    /* Default: sensor trigger. */
    float value = 0.0f;
    esp_err_t err = read_sensor_value(rule, &value);
    if (err != ESP_OK) {
        return err;
    }
    *out_value = value;
    *out_active = desired_active(rule->op, value, rule->threshold, rule->hysteresis,
                                 cur_state == CAP_AUTOMATION_STATE_ACTIVE);
    return ESP_OK;
}

/* Evaluate one snapshotted rule outside the lock, then commit the result. */
static void evaluate_rule(const cap_automation_rule_t *rule,
                          cap_automation_rule_state_t cur_state,
                          int64_t cur_last_action_ms)
{
    int64_t now_ms = cap_automation_now_ms();
    float value = 0.0f;
    bool active = false;

    esp_err_t err = rule_compute_active(rule, cur_state, &active, &value);
    if (err != ESP_OK) {
        /* Failed read: do NOT actuate blindly. Record and retry next tick. */
        commit_result(rule->id, false, 0.0f, false, cur_state, false, err, now_ms);
        return;
    }

    cap_automation_rule_state_t new_state =
        active ? CAP_AUTOMATION_STATE_ACTIVE : CAP_AUTOMATION_STATE_IDLE;

    bool state_changed = (new_state != cur_state);
    /* Force the first actuation so the physical pin matches the rule on boot. */
    bool need_apply = state_changed || (cur_last_action_ms == 0);

    if (!need_apply) {
        commit_result(rule->id, true, value, false, cur_state, false, ESP_OK, now_ms);
        return;
    }

    bool level = active ? rule->on_level : !rule->on_level;
    esp_err_t act_err = write_action_level(rule, level);
    if (act_err != ESP_OK) {
        /* Keep the old state so the transition is retried next tick. */
        commit_result(rule->id, true, value, false, cur_state, false, act_err, now_ms);
        return;
    }

    if (rule->trigger == CAP_AUTOMATION_TRIGGER_PIN) {
        ESP_LOGI(TAG, "rule %s: %s -> %s (pin %s level=%d want=%d) action=%s level=%d",
                 rule->id,
                 cur_state == CAP_AUTOMATION_STATE_ACTIVE ? "active" : "idle",
                 new_state == CAP_AUTOMATION_STATE_ACTIVE ? "active" : "idle",
                 rule->input, value != 0.0f ? 1 : 0, rule->input_active_level ? 1 : 0,
                 rule->action, level ? 1 : 0);
    } else {
        ESP_LOGI(TAG, "rule %s: %s -> %s (value=%.2f %s %.2f) action=%s level=%d",
                 rule->id,
                 cur_state == CAP_AUTOMATION_STATE_ACTIVE ? "active" : "idle",
                 new_state == CAP_AUTOMATION_STATE_ACTIVE ? "active" : "idle",
                 value, cap_automation_op_to_string(rule->op), rule->threshold,
                 rule->action, level ? 1 : 0);
    }

    commit_result(rule->id, true, value, true, new_state, true, ESP_OK, now_ms);
}

static void cap_automation_eval_tick(void)
{
    /* Snapshot the enabled rules under the lock, then run Lua without it. */
    size_t max = s_cap_automation.max_rules;
    cap_automation_rule_t *rules = calloc(max, sizeof(cap_automation_rule_t));
    cap_automation_rule_state_t *states = calloc(max, sizeof(cap_automation_rule_state_t));
    int64_t *last_actions = calloc(max, sizeof(int64_t));
    if (!rules || !states || !last_actions) {
        free(rules);
        free(states);
        free(last_actions);
        return;
    }

    size_t n = 0;
    cap_automation_lock();
    for (size_t i = 0; i < max; i++) {
        cap_automation_entry_t *e = &s_cap_automation.entries[i];
        if (!e->occupied || !e->rule.enabled) {
            continue;
        }
        rules[n] = e->rule;
        states[n] = e->state;
        last_actions[n] = e->last_action_ms;
        n++;
    }
    cap_automation_unlock();

    for (size_t i = 0; i < n; i++) {
        if (s_cap_automation.stop_requested) {
            break;
        }
        evaluate_rule(&rules[i], states[i], last_actions[i]);
    }

    free(rules);
    free(states);
    free(last_actions);
}

static void cap_automation_task(void *arg)
{
    (void)arg;
    ESP_LOGI(TAG, "automation task started (tick=%ums)",
             (unsigned)s_cap_automation.config.tick_ms);
    while (!s_cap_automation.stop_requested) {
        cap_automation_eval_tick();
        vTaskDelay(pdMS_TO_TICKS(s_cap_automation.config.tick_ms));
    }
    s_cap_automation.started = false;
    s_cap_automation.task_handle = NULL;
    claw_task_delete(NULL);
}

/* ------------------------------------------------------------------ */
/* Slot helpers                                                        */
/* ------------------------------------------------------------------ */

static ssize_t find_index_locked(const char *id)
{
    if (!id || !id[0]) {
        return -1;
    }
    for (size_t i = 0; i < s_cap_automation.max_rules; i++) {
        if (s_cap_automation.entries[i].occupied &&
                strcmp(s_cap_automation.entries[i].rule.id, id) == 0) {
            return (ssize_t)i;
        }
    }
    return -1;
}

static ssize_t find_free_index_locked(void)
{
    for (size_t i = 0; i < s_cap_automation.max_rules; i++) {
        if (!s_cap_automation.entries[i].occupied) {
            return (ssize_t)i;
        }
    }
    return -1;
}

static size_t active_count_locked(void)
{
    size_t count = 0;
    for (size_t i = 0; i < s_cap_automation.max_rules; i++) {
        if (s_cap_automation.entries[i].occupied) {
            count++;
        }
    }
    return count;
}

static esp_err_t persist_locked(void)
{
    return cap_automation_save_rules(s_cap_automation.rules_path,
                                     s_cap_automation.entries,
                                     s_cap_automation.max_rules);
}

/* ------------------------------------------------------------------ */
/* Validation                                                          */
/* ------------------------------------------------------------------ */

esp_err_t cap_automation_validate(const cap_automation_rule_t *rule,
                                  char *err_msg, size_t err_size)
{
#define FAIL(msg) do { if (err_msg) { snprintf(err_msg, err_size, msg); } \
                       return ESP_ERR_INVALID_ARG; } while (0)

    if (!rule) {
        FAIL("rule is null");
    }
    if (!rule->id[0]) {
        FAIL("rule id is empty");
    }
    if (rule->trigger != CAP_AUTOMATION_TRIGGER_SENSOR &&
            rule->trigger != CAP_AUTOMATION_TRIGGER_PIN) {
        FAIL("trigger must be 'sensor' or 'pin'");
    }
    if (!rule->action[0]) {
        FAIL("rule action is empty");
    }

    claw_resource_t res;

    /* Trigger-specific checks. */
    if (rule->trigger == CAP_AUTOMATION_TRIGGER_PIN) {
        if (!rule->input[0]) {
            FAIL("pin rule input is empty");
        }
        if (claw_resource_map_get_by_name(rule->input, &res) != ESP_OK) {
            FAIL("input resource not found in resource map");
        }
        if (!is_input_type(res.type)) {
            FAIL("input resource type is not an input (gpio_in/button)");
        }
    } else {
        if (!rule->sensor[0]) {
            FAIL("rule sensor is empty");
        }
        if (strcmp(rule->metric, "temperature") != 0 &&
                strcmp(rule->metric, "humidity") != 0) {
            FAIL("metric must be 'temperature' or 'humidity'");
        }
        if (!isfinite(rule->threshold)) {
            FAIL("threshold must be a finite number");
        }
        if (!isfinite(rule->hysteresis) || rule->hysteresis < 0.0f) {
            FAIL("hysteresis must be a finite number >= 0");
        }
        if (claw_resource_map_get_by_name(rule->sensor, &res) != ESP_OK) {
            FAIL("sensor resource not found in resource map");
        }
        const char *dht_key = NULL;
        if (!sensor_type_to_dht_key(res.type, &dht_key)) {
            FAIL("sensor resource type is not a supported sensor (DHT family)");
        }
    }

    /* Action is common to every trigger type. */
    if (claw_resource_map_get_by_name(rule->action, &res) != ESP_OK) {
        FAIL("action resource not found in resource map");
    }
    if (!is_output_type(res.type)) {
        FAIL("action resource type is not an output (gpio_out/relay/led)");
    }

    return ESP_OK;
#undef FAIL
}

/* ------------------------------------------------------------------ */
/* Lifecycle                                                           */
/* ------------------------------------------------------------------ */

esp_err_t cap_automation_init(const cap_automation_config_t *config)
{
    if (s_cap_automation.initialized) {
        return ESP_ERR_INVALID_STATE;
    }
    if (!config || !config->rules_path || !config->rules_path[0]) {
        return ESP_ERR_INVALID_ARG;
    }

    if (!s_cap_automation.mutex) {
        s_cap_automation.mutex = xSemaphoreCreateRecursiveMutex();
    }
    if (!s_cap_automation.mutex) {
        return ESP_ERR_NO_MEM;
    }

    s_cap_automation.config = *config;
    if (s_cap_automation.config.tick_ms == 0) {
        s_cap_automation.config.tick_ms = CAP_AUTOMATION_DEFAULT_TICK_MS;
    }
    if (s_cap_automation.config.max_rules == 0) {
        s_cap_automation.config.max_rules = CAP_AUTOMATION_MAX_RULES;
    }
    if (s_cap_automation.config.task_stack_size == 0) {
        s_cap_automation.config.task_stack_size = CAP_AUTOMATION_DEFAULT_STACK;
    }
    if (s_cap_automation.config.task_priority == 0) {
        s_cap_automation.config.task_priority = CAP_AUTOMATION_DEFAULT_PRIORITY;
    }
    if (s_cap_automation.config.lua_timeout_ms == 0) {
        s_cap_automation.config.lua_timeout_ms = CAP_AUTOMATION_DEFAULT_LUA_TIMEOUT;
    }

    strlcpy(s_cap_automation.rules_path, config->rules_path,
            sizeof(s_cap_automation.rules_path));

    /* Resolve the firmware-baked Lua helpers under the read-only SYSTEM root. */
    ESP_RETURN_ON_ERROR(claw_paths_join(CLAW_PATH_SYSTEM, READ_SENSOR_SCRIPT,
                                        s_cap_automation.read_sensor_script,
                                        sizeof(s_cap_automation.read_sensor_script)),
                        TAG, "Failed to resolve read_sensor script path");
    ESP_RETURN_ON_ERROR(claw_paths_join(CLAW_PATH_SYSTEM, READ_PIN_SCRIPT,
                                        s_cap_automation.read_pin_script,
                                        sizeof(s_cap_automation.read_pin_script)),
                        TAG, "Failed to resolve read_pin script path");
    ESP_RETURN_ON_ERROR(claw_paths_join(CLAW_PATH_SYSTEM, SET_GPIO_SCRIPT,
                                        s_cap_automation.set_gpio_script,
                                        sizeof(s_cap_automation.set_gpio_script)),
                        TAG, "Failed to resolve set_gpio script path");

    s_cap_automation.max_rules = s_cap_automation.config.max_rules;
    s_cap_automation.entries = calloc(s_cap_automation.max_rules,
                                      sizeof(cap_automation_entry_t));
    if (!s_cap_automation.entries) {
        return ESP_ERR_NO_MEM;
    }

    cap_automation_lock();
    {
        cap_automation_rule_t *rules = calloc(s_cap_automation.max_rules,
                                              sizeof(cap_automation_rule_t));
        size_t count = 0;
        if (!rules) {
            cap_automation_unlock();
            return ESP_ERR_NO_MEM;
        }
        cap_automation_load_rules(s_cap_automation.rules_path, rules,
                                  s_cap_automation.max_rules, &count);
        for (size_t i = 0; i < count; i++) {
            char err_msg[96] = {0};
            if (cap_automation_validate(&rules[i], err_msg, sizeof(err_msg)) != ESP_OK) {
                ESP_LOGW(TAG, "dropping invalid rule '%s' at boot: %s",
                         rules[i].id, err_msg);
                continue;
            }
            cap_automation_entry_t *e = &s_cap_automation.entries[i];
            e->occupied = true;
            e->rule = rules[i];
            e->state = CAP_AUTOMATION_STATE_IDLE;
            e->last_action_ms = 0;   /* force first actuation */
        }
        s_cap_automation.rule_count = active_count_locked();
        free(rules);
    }
    cap_automation_unlock();

    s_cap_automation.initialized = true;
    ESP_LOGI(TAG, "initialized with %u rule(s) from %s",
             (unsigned)s_cap_automation.rule_count, s_cap_automation.rules_path);
    return ESP_OK;
}

esp_err_t cap_automation_start(void)
{
    claw_task_config_t task_config = {
        .name = "cap_automation",
        .stack_size = s_cap_automation.config.task_stack_size,
        .priority = s_cap_automation.config.task_priority,
        .core_id = s_cap_automation.config.task_core,
        .stack_policy = CLAW_TASK_STACK_PREFER_PSRAM,
    };

    if (!s_cap_automation.initialized) {
        return ESP_ERR_INVALID_STATE;
    }
    if (s_cap_automation.started) {
        return ESP_OK;
    }

    s_cap_automation.stop_requested = false;
    BaseType_t ok = claw_task_create(&task_config, cap_automation_task, NULL,
                                     &s_cap_automation.task_handle);
    if (ok != pdPASS) {
        s_cap_automation.task_handle = NULL;
        return ESP_FAIL;
    }
    s_cap_automation.started = true;
    return ESP_OK;
}

esp_err_t cap_automation_stop(void)
{
    if (!s_cap_automation.started || !s_cap_automation.task_handle) {
        return ESP_OK;
    }
    s_cap_automation.stop_requested = true;
    while (s_cap_automation.task_handle) {
        vTaskDelay(pdMS_TO_TICKS(20));
    }
    return ESP_OK;
}

esp_err_t cap_automation_reload(void)
{
    if (!s_cap_automation.initialized) {
        return ESP_ERR_INVALID_STATE;
    }

    cap_automation_rule_t *rules = calloc(s_cap_automation.max_rules,
                                          sizeof(cap_automation_rule_t));
    if (!rules) {
        return ESP_ERR_NO_MEM;
    }
    size_t count = 0;
    cap_automation_load_rules(s_cap_automation.rules_path, rules,
                              s_cap_automation.max_rules, &count);

    cap_automation_lock();
    memset(s_cap_automation.entries, 0,
           s_cap_automation.max_rules * sizeof(cap_automation_entry_t));
    for (size_t i = 0; i < count; i++) {
        char err_msg[96] = {0};
        if (cap_automation_validate(&rules[i], err_msg, sizeof(err_msg)) != ESP_OK) {
            ESP_LOGW(TAG, "reload: dropping invalid rule '%s': %s", rules[i].id, err_msg);
            continue;
        }
        cap_automation_entry_t *e = &s_cap_automation.entries[i];
        e->occupied = true;
        e->rule = rules[i];
        e->state = CAP_AUTOMATION_STATE_IDLE;
        e->last_action_ms = 0;
    }
    s_cap_automation.rule_count = active_count_locked();
    cap_automation_unlock();

    free(rules);
    return ESP_OK;
}

/* ------------------------------------------------------------------ */
/* CRUD                                                                */
/* ------------------------------------------------------------------ */

esp_err_t cap_automation_add(const cap_automation_rule_t *rule)
{
    if (!s_cap_automation.initialized || !rule) {
        return ESP_ERR_INVALID_STATE;
    }

    char err_msg[96] = {0};
    if (cap_automation_validate(rule, err_msg, sizeof(err_msg)) != ESP_OK) {
        ESP_LOGW(TAG, "add rejected: %s", err_msg);
        return ESP_ERR_INVALID_ARG;
    }

    cap_automation_lock();
    ssize_t index = find_index_locked(rule->id);
    bool replacing = (index >= 0);
    if (!replacing) {
        index = find_free_index_locked();
        if (index < 0) {
            cap_automation_unlock();
            return ESP_ERR_NO_MEM;   /* > max_rules */
        }
    }

    cap_automation_entry_t previous = s_cap_automation.entries[index];
    cap_automation_entry_t *e = &s_cap_automation.entries[index];
    memset(e, 0, sizeof(*e));
    e->occupied = true;
    e->rule = *rule;
    e->state = CAP_AUTOMATION_STATE_IDLE;
    e->last_action_ms = 0;   /* force first actuation */
    s_cap_automation.rule_count = active_count_locked();

    esp_err_t err = persist_locked();
    if (err != ESP_OK) {
        s_cap_automation.entries[index] = previous;
        s_cap_automation.rule_count = active_count_locked();
    }
    cap_automation_unlock();
    return err;
}

esp_err_t cap_automation_remove(const char *id)
{
    if (!s_cap_automation.initialized || !id || !id[0]) {
        return ESP_ERR_INVALID_ARG;
    }
    cap_automation_lock();
    ssize_t index = find_index_locked(id);
    if (index < 0) {
        cap_automation_unlock();
        return ESP_ERR_NOT_FOUND;
    }
    cap_automation_entry_t previous = s_cap_automation.entries[index];
    memset(&s_cap_automation.entries[index], 0, sizeof(cap_automation_entry_t));
    s_cap_automation.rule_count = active_count_locked();
    esp_err_t err = persist_locked();
    if (err != ESP_OK) {
        s_cap_automation.entries[index] = previous;
        s_cap_automation.rule_count = active_count_locked();
    }
    cap_automation_unlock();
    return err;
}

esp_err_t cap_automation_enable(const char *id, bool enabled)
{
    if (!s_cap_automation.initialized || !id || !id[0]) {
        return ESP_ERR_INVALID_ARG;
    }
    cap_automation_lock();
    ssize_t index = find_index_locked(id);
    if (index < 0) {
        cap_automation_unlock();
        return ESP_ERR_NOT_FOUND;
    }
    cap_automation_entry_t *e = &s_cap_automation.entries[index];
    bool previous = e->rule.enabled;
    e->rule.enabled = enabled;
    /* Re-enabling forces a fresh actuation so the pin matches reality again. */
    if (enabled && !previous) {
        e->last_action_ms = 0;
        e->state = CAP_AUTOMATION_STATE_IDLE;
    }
    esp_err_t err = persist_locked();
    if (err != ESP_OK) {
        e->rule.enabled = previous;
    }
    cap_automation_unlock();
    return err;
}

/* ------------------------------------------------------------------ */
/* JSON views                                                          */
/* ------------------------------------------------------------------ */

static cJSON *entry_to_json(const cap_automation_entry_t *e)
{
    cJSON *obj = cJSON_CreateObject();
    if (!obj) {
        return NULL;
    }
    cap_automation_rule_to_json(&e->rule, obj);
    cJSON_AddStringToObject(obj, "state",
                            e->state == CAP_AUTOMATION_STATE_ACTIVE ? "active" : "idle");
    if (e->last_value_valid) {
        cJSON_AddNumberToObject(obj, "last_value", e->last_value);
    } else {
        cJSON_AddNullToObject(obj, "last_value");
    }
    cJSON_AddNumberToObject(obj, "last_eval_ms", (double)e->last_eval_ms);
    cJSON_AddStringToObject(obj, "last_error", esp_err_to_name(e->last_error));
    return obj;
}

esp_err_t cap_automation_list_json(char *buf, size_t size)
{
    if (!s_cap_automation.initialized || !buf || size == 0) {
        return ESP_ERR_INVALID_ARG;
    }
    cJSON *root = cJSON_CreateArray();
    if (!root) {
        return ESP_ERR_NO_MEM;
    }
    cap_automation_lock();
    for (size_t i = 0; i < s_cap_automation.max_rules; i++) {
        if (!s_cap_automation.entries[i].occupied) {
            continue;
        }
        cJSON *obj = entry_to_json(&s_cap_automation.entries[i]);
        if (obj) {
            cJSON_AddItemToArray(root, obj);
        }
    }
    cap_automation_unlock();

    char *rendered = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (!rendered) {
        return ESP_ERR_NO_MEM;
    }
    strlcpy(buf, rendered, size);
    free(rendered);
    return ESP_OK;
}

esp_err_t cap_automation_get_json(const char *id, char *buf, size_t size)
{
    if (!s_cap_automation.initialized || !id || !buf || size == 0) {
        return ESP_ERR_INVALID_ARG;
    }
    cap_automation_lock();
    ssize_t index = find_index_locked(id);
    if (index < 0) {
        cap_automation_unlock();
        return ESP_ERR_NOT_FOUND;
    }
    cJSON *obj = entry_to_json(&s_cap_automation.entries[index]);
    cap_automation_unlock();
    if (!obj) {
        return ESP_ERR_NO_MEM;
    }
    char *rendered = cJSON_PrintUnformatted(obj);
    cJSON_Delete(obj);
    if (!rendered) {
        return ESP_ERR_NO_MEM;
    }
    strlcpy(buf, rendered, size);
    free(rendered);
    return ESP_OK;
}
