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

static esp_err_t console_exec_handler(httpd_req_t *req)
{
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
    const httpd_uri_t handler = {
        .uri = "/api/console/exec",
        .method = HTTP_POST,
        .handler = console_exec_handler,
    };
    return httpd_register_uri_handler(server, &handler);
}

#endif /* CONFIG_APP_CLAW_WEB_CONSOLE */
