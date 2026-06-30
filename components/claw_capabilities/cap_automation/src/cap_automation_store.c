/*
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "cap_automation_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "esp_log.h"

#define TAG "cap_automation_store"

#define CAP_AUTOMATION_MAX_FILE_BYTES (16 * 1024)

bool cap_automation_op_from_string(const char *s, cap_automation_op_t *out)
{
    if (!s || !out) {
        return false;
    }
    if (strcmp(s, ">") == 0) {
        *out = CAP_AUTOMATION_OP_GT;
    } else if (strcmp(s, "<") == 0) {
        *out = CAP_AUTOMATION_OP_LT;
    } else if (strcmp(s, ">=") == 0) {
        *out = CAP_AUTOMATION_OP_GTE;
    } else if (strcmp(s, "<=") == 0) {
        *out = CAP_AUTOMATION_OP_LTE;
    } else {
        return false;
    }
    return true;
}

const char *cap_automation_op_to_string(cap_automation_op_t op)
{
    switch (op) {
    case CAP_AUTOMATION_OP_GT:  return ">";
    case CAP_AUTOMATION_OP_LT:  return "<";
    case CAP_AUTOMATION_OP_GTE: return ">=";
    case CAP_AUTOMATION_OP_LTE: return "<=";
    default:                    return ">";
    }
}

bool cap_automation_trigger_from_string(const char *s, cap_automation_trigger_type_t *out)
{
    if (!s || !out) {
        return false;
    }
    if (strcmp(s, "sensor") == 0) {
        *out = CAP_AUTOMATION_TRIGGER_SENSOR;
    } else if (strcmp(s, "pin") == 0) {
        *out = CAP_AUTOMATION_TRIGGER_PIN;
    } else {
        return false;
    }
    return true;
}

const char *cap_automation_trigger_to_string(cap_automation_trigger_type_t t)
{
    switch (t) {
    case CAP_AUTOMATION_TRIGGER_SENSOR: return "sensor";
    case CAP_AUTOMATION_TRIGGER_PIN:    return "pin";
    default:                            return "sensor";
    }
}

/* Parse the sensor-trigger fields (sensor, metric, op, threshold, hysteresis). */
static esp_err_t parse_sensor_fields(const cJSON *obj, cap_automation_rule_t *rule,
                                     char *err_msg, size_t err_size)
{
    const cJSON *sensor = cJSON_GetObjectItemCaseSensitive(obj, "sensor");
    const cJSON *metric = cJSON_GetObjectItemCaseSensitive(obj, "metric");
    const cJSON *op = cJSON_GetObjectItemCaseSensitive(obj, "op");
    const cJSON *threshold = cJSON_GetObjectItemCaseSensitive(obj, "threshold");
    const cJSON *hysteresis = cJSON_GetObjectItemCaseSensitive(obj, "hysteresis");

    if (!cJSON_IsString(sensor) || !sensor->valuestring[0]) {
        if (err_msg) { snprintf(err_msg, err_size, "sensor rule needs a string sensor"); }
        return ESP_ERR_INVALID_ARG;
    }
    if (!cJSON_IsString(op) ||
            !cap_automation_op_from_string(op->valuestring, &rule->op)) {
        if (err_msg) { snprintf(err_msg, err_size, "rule op must be one of >, <, >=, <="); }
        return ESP_ERR_INVALID_ARG;
    }
    if (!cJSON_IsNumber(threshold)) {
        if (err_msg) { snprintf(err_msg, err_size, "rule threshold must be a number"); }
        return ESP_ERR_INVALID_ARG;
    }

    strlcpy(rule->sensor, sensor->valuestring, sizeof(rule->sensor));
    if (cJSON_IsString(metric) && metric->valuestring[0]) {
        strlcpy(rule->metric, metric->valuestring, sizeof(rule->metric));
    } else {
        strlcpy(rule->metric, "temperature", sizeof(rule->metric));
    }
    rule->threshold = (float)threshold->valuedouble;
    rule->hysteresis = cJSON_IsNumber(hysteresis) ? (float)hysteresis->valuedouble : 0.0f;
    return ESP_OK;
}

/* Parse the pin-trigger fields (input resource + active line level). */
static esp_err_t parse_pin_fields(const cJSON *obj, cap_automation_rule_t *rule,
                                  char *err_msg, size_t err_size)
{
    const cJSON *input = cJSON_GetObjectItemCaseSensitive(obj, "input");
    const cJSON *level = cJSON_GetObjectItemCaseSensitive(obj, "level");

    if (!cJSON_IsString(input) || !input->valuestring[0]) {
        if (err_msg) { snprintf(err_msg, err_size, "pin rule needs a string input"); }
        return ESP_ERR_INVALID_ARG;
    }
    strlcpy(rule->input, input->valuestring, sizeof(rule->input));
    /* "level" is the line state that counts as active; default HIGH (true). */
    rule->input_active_level = cJSON_IsBool(level) ? cJSON_IsTrue(level) : true;
    return ESP_OK;
}

esp_err_t cap_automation_parse_rule_json(const cJSON *obj,
                                         cap_automation_rule_t *rule,
                                         char *err_msg, size_t err_size)
{
    if (!cJSON_IsObject(obj) || !rule) {
        if (err_msg) {
            snprintf(err_msg, err_size, "rule must be an object");
        }
        return ESP_ERR_INVALID_ARG;
    }

    memset(rule, 0, sizeof(*rule));

    const cJSON *id = cJSON_GetObjectItemCaseSensitive(obj, "id");
    const cJSON *name = cJSON_GetObjectItemCaseSensitive(obj, "name");
    const cJSON *enabled = cJSON_GetObjectItemCaseSensitive(obj, "enabled");
    const cJSON *trigger = cJSON_GetObjectItemCaseSensitive(obj, "trigger");
    const cJSON *action = cJSON_GetObjectItemCaseSensitive(obj, "action");
    const cJSON *on = cJSON_GetObjectItemCaseSensitive(obj, "on");

    if (!cJSON_IsString(id) || !id->valuestring[0]) {
        if (err_msg) {
            snprintf(err_msg, err_size, "rule needs a non-empty string id");
        }
        return ESP_ERR_INVALID_ARG;
    }
    /* Absent "trigger" => sensor, so Phase B rules load unchanged. */
    if (cJSON_IsString(trigger) && trigger->valuestring[0]) {
        if (!cap_automation_trigger_from_string(trigger->valuestring, &rule->trigger)) {
            if (err_msg) {
                snprintf(err_msg, err_size, "trigger must be 'sensor' or 'pin'");
            }
            return ESP_ERR_INVALID_ARG;
        }
    } else {
        rule->trigger = CAP_AUTOMATION_TRIGGER_SENSOR;
    }
    if (!cJSON_IsString(action) || !action->valuestring[0]) {
        if (err_msg) {
            snprintf(err_msg, err_size, "rule needs a string action");
        }
        return ESP_ERR_INVALID_ARG;
    }

    esp_err_t terr = ESP_OK;
    switch (rule->trigger) {
    case CAP_AUTOMATION_TRIGGER_PIN:
        terr = parse_pin_fields(obj, rule, err_msg, err_size);
        break;
    case CAP_AUTOMATION_TRIGGER_SENSOR:
    default:
        terr = parse_sensor_fields(obj, rule, err_msg, err_size);
        break;
    }
    if (terr != ESP_OK) {
        return terr;
    }

    strlcpy(rule->id, id->valuestring, sizeof(rule->id));
    if (cJSON_IsString(name)) {
        strlcpy(rule->name, name->valuestring, sizeof(rule->name));
    }
    strlcpy(rule->action, action->valuestring, sizeof(rule->action));
    rule->enabled = cJSON_IsBool(enabled) ? cJSON_IsTrue(enabled) : true;
    rule->on_level = cJSON_IsBool(on) ? cJSON_IsTrue(on) : true;

    return ESP_OK;
}

esp_err_t cap_automation_load_rules(const char *path,
                                    cap_automation_rule_t *rules,
                                    size_t max_rules,
                                    size_t *out_count)
{
    if (!path || !rules || !out_count) {
        return ESP_ERR_INVALID_ARG;
    }
    *out_count = 0;

    FILE *f = fopen(path, "rb");
    if (!f) {
        ESP_LOGI(TAG, "no rules file at %s, starting empty", path);
        return ESP_OK;
    }

    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (size <= 0 || size > CAP_AUTOMATION_MAX_FILE_BYTES) {
        fclose(f);
        ESP_LOGW(TAG, "rules file size %ld out of range, starting empty", size);
        return ESP_OK;
    }

    char *buf = malloc(size + 1);
    if (!buf) {
        fclose(f);
        return ESP_ERR_NO_MEM;
    }
    size_t read = fread(buf, 1, size, f);
    fclose(f);
    buf[read] = '\0';

    cJSON *root = cJSON_Parse(buf);
    free(buf);
    if (!root) {
        ESP_LOGW(TAG, "rules file is not valid JSON, starting empty");
        return ESP_OK;
    }

    const cJSON *arr = cJSON_GetObjectItemCaseSensitive(root, "rules");
    if (cJSON_IsArray(arr)) {
        const cJSON *it = NULL;
        cJSON_ArrayForEach(it, arr) {
            if (*out_count >= max_rules) {
                ESP_LOGW(TAG, "rules file has more than %u rules, ignoring extras",
                         (unsigned)max_rules);
                break;
            }
            char err_msg[96] = {0};
            cap_automation_rule_t parsed;
            if (cap_automation_parse_rule_json(it, &parsed, err_msg, sizeof(err_msg)) != ESP_OK) {
                ESP_LOGW(TAG, "skipping malformed rule: %s", err_msg);
                continue;
            }
            rules[*out_count] = parsed;
            (*out_count)++;
        }
    }

    cJSON_Delete(root);
    return ESP_OK;
}

void cap_automation_rule_to_json(const cap_automation_rule_t *rule, cJSON *obj)
{
    if (!rule || !obj) {
        return;
    }
    cJSON_AddStringToObject(obj, "id", rule->id);
    cJSON_AddStringToObject(obj, "name", rule->name);
    cJSON_AddBoolToObject(obj, "enabled", rule->enabled);
    cJSON_AddStringToObject(obj, "trigger", cap_automation_trigger_to_string(rule->trigger));

    switch (rule->trigger) {
    case CAP_AUTOMATION_TRIGGER_PIN:
        cJSON_AddStringToObject(obj, "input", rule->input);
        cJSON_AddBoolToObject(obj, "level", rule->input_active_level);
        break;
    case CAP_AUTOMATION_TRIGGER_SENSOR:
    default:
        cJSON_AddStringToObject(obj, "sensor", rule->sensor);
        cJSON_AddStringToObject(obj, "metric", rule->metric);
        cJSON_AddStringToObject(obj, "op", cap_automation_op_to_string(rule->op));
        cJSON_AddNumberToObject(obj, "threshold", rule->threshold);
        cJSON_AddNumberToObject(obj, "hysteresis", rule->hysteresis);
        break;
    }

    cJSON_AddStringToObject(obj, "action", rule->action);
    cJSON_AddBoolToObject(obj, "on", rule->on_level);
}

/* Best-effort: create the parent directory of an absolute file path. */
static void ensure_parent_dir(const char *path)
{
    const char *slash = strrchr(path, '/');
    if (!slash || slash == path) {
        return;
    }
    char dir[CAP_AUTOMATION_PATH_BUF_LEN];
    size_t len = (size_t)(slash - path);
    if (len >= sizeof(dir)) {
        return;
    }
    memcpy(dir, path, len);
    dir[len] = '\0';
    mkdir(dir, 0775);
}

esp_err_t cap_automation_save_rules(const char *path,
                                    const cap_automation_entry_t *entries,
                                    size_t entry_count)
{
    if (!path || !entries) {
        return ESP_ERR_INVALID_ARG;
    }

    cJSON *root = cJSON_CreateObject();
    if (!root) {
        return ESP_ERR_NO_MEM;
    }
    cJSON_AddNumberToObject(root, "version", CAP_AUTOMATION_RULES_VERSION);
    cJSON *arr = cJSON_AddArrayToObject(root, "rules");
    if (!arr) {
        cJSON_Delete(root);
        return ESP_ERR_NO_MEM;
    }

    for (size_t i = 0; i < entry_count; i++) {
        if (!entries[i].occupied) {
            continue;
        }
        cJSON *obj = cJSON_CreateObject();
        if (!obj) {
            cJSON_Delete(root);
            return ESP_ERR_NO_MEM;
        }
        cap_automation_rule_to_json(&entries[i].rule, obj);
        cJSON_AddItemToArray(arr, obj);
    }

    char *payload = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (!payload) {
        return ESP_ERR_NO_MEM;
    }

    ensure_parent_dir(path);

    FILE *f = fopen(path, "wb");
    if (!f) {
        ESP_LOGE(TAG, "cannot open %s for write", path);
        free(payload);
        return ESP_FAIL;
    }
    size_t len = strlen(payload);
    size_t written = fwrite(payload, 1, len, f);
    fclose(f);
    free(payload);
    if (written != len) {
        ESP_LOGE(TAG, "short write to %s (%u/%u)", path, (unsigned)written, (unsigned)len);
        return ESP_FAIL;
    }
    return ESP_OK;
}
