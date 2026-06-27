/*
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Web console endpoint: runs a firmware command line through the existing
 * esp_console command registry and returns its stdout.
 *
 * SECURITY: this lets anyone who can reach the device's web UI execute arbitrary
 * registered console commands. It is a debugging tool, gated behind
 * CONFIG_APP_CLAW_WEB_CONSOLE (disabled by default). Do not enable on untrusted
 * networks.
 */
#include "http_server_priv.h"

#if CONFIG_APP_CLAW_WEB_CONSOLE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_console.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

#define CONSOLE_MAX_CMD_LEN 256
#define CONSOLE_MAX_OUTPUT  4096

/* Command argtables are static per command, so two concurrent runs of the same
 * command would race. Serialise every execution. */
static SemaphoreHandle_t s_console_lock;

/* Runtime enable toggle (layer 2). Always starts OFF on boot — the console must
 * be explicitly enabled each session. Not persisted: a reboot is a safe reset.
 * RAM-only read, so the exec gate costs nothing. */
static bool s_console_enabled;

static esp_err_t console_state_handler(httpd_req_t *req)
{
    cJSON *root = cJSON_CreateObject();
    if (!root) {
        httpd_resp_send_500(req);
        return ESP_ERR_NO_MEM;
    }
    cJSON_AddBoolToObject(root, "enabled", s_console_enabled);
    return http_server_send_json_response(req, root);
}

static esp_err_t console_enable_handler(httpd_req_t *req)
{
    cJSON *root = NULL;
    if (http_server_parse_json_body(req, &root) != ESP_OK) {
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid JSON body");
    }
    const cJSON *jen = cJSON_GetObjectItemCaseSensitive(root, "enabled");
    if (!cJSON_IsBool(jen)) {
        cJSON_Delete(root);
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Missing boolean 'enabled'");
    }
    s_console_enabled = cJSON_IsTrue(jen);
    cJSON_Delete(root);

    cJSON *resp = cJSON_CreateObject();
    if (!resp) {
        httpd_resp_send_500(req);
        return ESP_ERR_NO_MEM;
    }
    cJSON_AddBoolToObject(resp, "enabled", s_console_enabled);
    return http_server_send_json_response(req, resp);
}

static esp_err_t console_exec_handler(httpd_req_t *req)
{
    if (!s_console_enabled) {
        httpd_resp_set_status(req, "403 Forbidden");
        httpd_resp_set_type(req, "application/json");
        return httpd_resp_sendstr(req, "{\"error\":\"console disabled\"}");
    }

    cJSON *root = NULL;
    if (http_server_parse_json_body(req, &root) != ESP_OK) {
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid JSON body");
    }

    const cJSON *jcmd = cJSON_GetObjectItemCaseSensitive(root, "cmd");
    if (!cJSON_IsString(jcmd) || jcmd->valuestring[0] == '\0') {
        cJSON_Delete(root);
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Missing 'cmd'");
    }
    if (strlen(jcmd->valuestring) >= CONSOLE_MAX_CMD_LEN) {
        cJSON_Delete(root);
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Command too long");
    }

    char cmdline[CONSOLE_MAX_CMD_LEN];
    strlcpy(cmdline, jcmd->valuestring, sizeof(cmdline));
    cJSON_Delete(root);

    /* Capture this task's stdout into a memory stream while the command runs.
     * stdout is per-task in ESP-IDF, so only this handler's output is captured;
     * other tasks and ESP_LOG (its own vprintf) are unaffected. */
    char  *buf  = NULL;
    size_t size = 0;
    int    cmd_ret = 0;
    esp_err_t run_err = ESP_FAIL;

    if (s_console_lock) {
        xSemaphoreTake(s_console_lock, portMAX_DELAY);
    }
    FILE *mem = open_memstream(&buf, &size);
    if (mem) {
        FILE *saved = stdout;
        stdout = mem;
        run_err = esp_console_run(cmdline, &cmd_ret);
        fflush(mem);
        stdout = saved;
        fclose(mem);  /* buf/size are valid after close */
    }
    if (s_console_lock) {
        xSemaphoreGive(s_console_lock);
    }

    cJSON *resp = cJSON_CreateObject();
    if (!resp) {
        free(buf);
        httpd_resp_send_500(req);
        return ESP_ERR_NO_MEM;
    }

    bool truncated = false;
    size_t out_len = size;
    if (out_len > CONSOLE_MAX_OUTPUT) {
        out_len = CONSOLE_MAX_OUTPUT;
        truncated = true;
    }

    /* Build a NUL-terminated, bounded copy for the JSON string. */
    char *outz = malloc(out_len + 1);
    if (outz) {
        if (buf && out_len > 0) {
            memcpy(outz, buf, out_len);
        }
        outz[out_len] = '\0';
    }

    int ret_value = cmd_ret;
    if (run_err != ESP_OK) {
        ret_value = -1;
    }

    if (run_err == ESP_ERR_NOT_FOUND && out_len == 0) {
        /* esp_console_run prints nothing for an unknown command — add a hint. */
        http_server_json_add_string(resp, "output", "Command not found\n");
    } else {
        http_server_json_add_string(resp, "output", outz ? outz : "");
    }
    cJSON_AddNumberToObject(resp, "ret", ret_value);
    cJSON_AddBoolToObject(resp, "truncated", truncated);

    free(outz);
    free(buf);
    return http_server_send_json_response(req, resp);
}

esp_err_t http_server_register_console_routes(httpd_handle_t server)
{
    if (!s_console_lock) {
        s_console_lock = xSemaphoreCreateMutex();
    }
    s_console_enabled = false; /* safe default: disabled on every boot */

    const httpd_uri_t handlers[] = {
        { .uri = "/api/console/exec",   .method = HTTP_POST, .handler = console_exec_handler },
        { .uri = "/api/console/state",  .method = HTTP_GET,  .handler = console_state_handler },
        { .uri = "/api/console/enable", .method = HTTP_POST, .handler = console_enable_handler },
    };
    for (size_t i = 0; i < sizeof(handlers) / sizeof(handlers[0]); i++) {
        esp_err_t err = httpd_register_uri_handler(server, &handlers[i]);
        if (err != ESP_OK) {
            return err;
        }
    }
    return ESP_OK;
}

#endif /* CONFIG_APP_CLAW_WEB_CONSOLE */
