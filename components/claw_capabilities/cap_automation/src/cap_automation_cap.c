/*
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "cap_automation_internal.h"

#include <stdio.h>
#include <string.h>

#include "claw_cap.h"
#include "esp_log.h"

#define TAG "cap_automation_cap"

/* Parse {"id":"..."} into id. */
static esp_err_t parse_id_input(const char *input_json, char *id, size_t id_size)
{
    cJSON *root = cJSON_Parse(input_json ? input_json : "{}");
    const cJSON *item = root ? cJSON_GetObjectItemCaseSensitive(root, "id") : NULL;
    if (!cJSON_IsString(item) || !item->valuestring[0]) {
        cJSON_Delete(root);
        return ESP_ERR_INVALID_ARG;
    }
    strlcpy(id, item->valuestring, id_size);
    cJSON_Delete(root);
    return ESP_OK;
}

/* Parse {"rule_json":"{...}"} into a rule struct. */
static esp_err_t parse_rule_input(const char *input_json, cap_automation_rule_t *rule,
                                  char *err_msg, size_t err_size)
{
    cJSON *root = cJSON_Parse(input_json ? input_json : "{}");
    if (!cJSON_IsObject(root)) {
        cJSON_Delete(root);
        if (err_msg) {
            snprintf(err_msg, err_size, "input must be an object");
        }
        return ESP_ERR_INVALID_ARG;
    }
    const cJSON *rj = cJSON_GetObjectItemCaseSensitive(root, "rule_json");
    if (!cJSON_IsString(rj) || !rj->valuestring[0]) {
        cJSON_Delete(root);
        if (err_msg) {
            snprintf(err_msg, err_size, "missing rule_json string");
        }
        return ESP_ERR_INVALID_ARG;
    }
    cJSON *rule_obj = cJSON_Parse(rj->valuestring);
    esp_err_t err = cap_automation_parse_rule_json(rule_obj, rule, err_msg, err_size);
    cJSON_Delete(rule_obj);
    cJSON_Delete(root);
    return err;
}

static esp_err_t exec_list(const char *input_json, const claw_cap_call_context_t *ctx,
                           char *output, size_t output_size)
{
    (void)input_json;
    (void)ctx;
    return cap_automation_list_json(output, output_size);
}

static esp_err_t exec_get(const char *input_json, const claw_cap_call_context_t *ctx,
                          char *output, size_t output_size)
{
    char id[CAP_AUTOMATION_ID_LEN] = {0};
    (void)ctx;
    if (parse_id_input(input_json, id, sizeof(id)) != ESP_OK) {
        snprintf(output, output_size, "Error: id required");
        return ESP_ERR_INVALID_ARG;
    }
    return cap_automation_get_json(id, output, output_size);
}

static esp_err_t exec_add(const char *input_json, const claw_cap_call_context_t *ctx,
                          char *output, size_t output_size)
{
    cap_automation_rule_t rule;
    char err_msg[96] = {0};
    (void)ctx;

    if (parse_rule_input(input_json, &rule, err_msg, sizeof(err_msg)) != ESP_OK) {
        snprintf(output, output_size, "Error: %s", err_msg);
        return ESP_ERR_INVALID_ARG;
    }
    esp_err_t err = cap_automation_add(&rule);
    if (err != ESP_OK) {
        snprintf(output, output_size, "Error: add failed (%s)", esp_err_to_name(err));
        return err;
    }
    return cap_automation_get_json(rule.id, output, output_size);
}

static esp_err_t exec_remove(const char *input_json, const claw_cap_call_context_t *ctx,
                             char *output, size_t output_size)
{
    char id[CAP_AUTOMATION_ID_LEN] = {0};
    (void)ctx;
    if (parse_id_input(input_json, id, sizeof(id)) != ESP_OK) {
        snprintf(output, output_size, "Error: id required");
        return ESP_ERR_INVALID_ARG;
    }
    esp_err_t err = cap_automation_remove(id);
    if (err != ESP_OK) {
        snprintf(output, output_size, "Error: remove failed (%s)", esp_err_to_name(err));
        return err;
    }
    snprintf(output, output_size, "{\"ok\":true,\"id\":\"%s\",\"removed\":true}", id);
    return ESP_OK;
}

static esp_err_t exec_enable_common(const char *input_json, char *output,
                                    size_t output_size, bool enabled)
{
    char id[CAP_AUTOMATION_ID_LEN] = {0};
    if (parse_id_input(input_json, id, sizeof(id)) != ESP_OK) {
        snprintf(output, output_size, "Error: id required");
        return ESP_ERR_INVALID_ARG;
    }
    esp_err_t err = cap_automation_enable(id, enabled);
    if (err != ESP_OK) {
        snprintf(output, output_size, "Error: enable failed (%s)", esp_err_to_name(err));
        return err;
    }
    snprintf(output, output_size, "{\"ok\":true,\"id\":\"%s\",\"enabled\":%s}",
             id, enabled ? "true" : "false");
    return ESP_OK;
}

static esp_err_t exec_enable(const char *input_json, const claw_cap_call_context_t *ctx,
                             char *output, size_t output_size)
{
    (void)ctx;
    return exec_enable_common(input_json, output, output_size, true);
}

static esp_err_t exec_disable(const char *input_json, const claw_cap_call_context_t *ctx,
                              char *output, size_t output_size)
{
    (void)ctx;
    return exec_enable_common(input_json, output, output_size, false);
}

static esp_err_t exec_reload(const char *input_json, const claw_cap_call_context_t *ctx,
                             char *output, size_t output_size)
{
    (void)input_json;
    (void)ctx;
    esp_err_t err = cap_automation_reload();
    if (err != ESP_OK) {
        snprintf(output, output_size, "Error: reload failed (%s)", esp_err_to_name(err));
        return err;
    }
    snprintf(output, output_size, "{\"ok\":true}");
    return ESP_OK;
}

#define RULE_JSON_SCHEMA \
    "{\"type\":\"object\",\"properties\":{\"rule_json\":{\"type\":\"string\"}},\"required\":[\"rule_json\"]}"
#define ID_SCHEMA \
    "{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"string\"}},\"required\":[\"id\"]}"
#define EMPTY_SCHEMA "{\"type\":\"object\",\"properties\":{}}"

static const claw_cap_descriptor_t s_descriptors[] = {
    {
        .id = "automation_list",
        .name = "automation_list",
        .family = "automation",
        .description = "List all automation rules and their runtime state.",
        .kind = CLAW_CAP_KIND_HYBRID,
        .cap_flags = CLAW_CAP_FLAG_CALLABLE_BY_LLM,
        .input_schema_json = EMPTY_SCHEMA,
        .execute = exec_list,
    },
    {
        .id = "automation_get",
        .name = "automation_get",
        .family = "automation",
        .description = "Get one automation rule by id.",
        .kind = CLAW_CAP_KIND_HYBRID,
        .cap_flags = CLAW_CAP_FLAG_CALLABLE_BY_LLM,
        .input_schema_json = ID_SCHEMA,
        .execute = exec_get,
    },
    {
        .id = "automation_add",
        .name = "automation_add",
        .family = "automation",
        .description = "Add or replace one automation rule from a rule_json string. "
                       "Common fields: id, name, enabled, trigger (sensor|pin; default sensor), "
                       "action, on. Sensor trigger: sensor, metric, op (>,<,>=,<=), threshold, "
                       "hysteresis. Pin trigger: input (gpio_in/button resource), level "
                       "(true=HIGH counts as active).",
        .kind = CLAW_CAP_KIND_HYBRID,
        .cap_flags = CLAW_CAP_FLAG_CALLABLE_BY_LLM,
        .input_schema_json = RULE_JSON_SCHEMA,
        .execute = exec_add,
    },
    {
        .id = "automation_remove",
        .name = "automation_remove",
        .family = "automation",
        .description = "Remove one automation rule by id.",
        .kind = CLAW_CAP_KIND_HYBRID,
        .cap_flags = CLAW_CAP_FLAG_CALLABLE_BY_LLM,
        .input_schema_json = ID_SCHEMA,
        .execute = exec_remove,
    },
    {
        .id = "automation_enable",
        .name = "automation_enable",
        .family = "automation",
        .description = "Enable one automation rule by id.",
        .kind = CLAW_CAP_KIND_HYBRID,
        .cap_flags = CLAW_CAP_FLAG_CALLABLE_BY_LLM,
        .input_schema_json = ID_SCHEMA,
        .execute = exec_enable,
    },
    {
        .id = "automation_disable",
        .name = "automation_disable",
        .family = "automation",
        .description = "Disable one automation rule by id.",
        .kind = CLAW_CAP_KIND_HYBRID,
        .cap_flags = CLAW_CAP_FLAG_CALLABLE_BY_LLM,
        .input_schema_json = ID_SCHEMA,
        .execute = exec_disable,
    },
    {
        .id = "automation_reload",
        .name = "automation_reload",
        .family = "automation",
        .description = "Reload automation rules from disk.",
        .kind = CLAW_CAP_KIND_HYBRID,
        .cap_flags = CLAW_CAP_FLAG_CALLABLE_BY_LLM,
        .input_schema_json = EMPTY_SCHEMA,
        .execute = exec_reload,
    },
};

static const claw_cap_group_t s_group = {
    .group_id = "cap_automation",
    .descriptors = s_descriptors,
    .descriptor_count = sizeof(s_descriptors) / sizeof(s_descriptors[0]),
};

esp_err_t cap_automation_register_group(void)
{
    if (claw_cap_group_exists(s_group.group_id)) {
        return ESP_OK;
    }
    return claw_cap_register_group(&s_group);
}
