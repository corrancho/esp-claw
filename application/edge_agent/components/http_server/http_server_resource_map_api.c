/*
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "http_server_priv.h"

#include "cJSON.h"
#include "esp_log.h"

#include "claw_resource_map.h"

#define TAG "http_server_resource_map_api"

/* GET /api/resources -> { resources, reserved_pins, factory_reserved, types } */
static esp_err_t resources_get_handler(httpd_req_t *req)
{
    cJSON *root = NULL;
    esp_err_t err = claw_resource_map_build_json(&root);
    if (err != ESP_OK || !root) {
        return httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR,
                                   "Failed to build resource map");
    }
    return http_server_send_json_response(req, root);
}

/* PUT /api/resources -> validate + persist, returns 400 with reason on conflict */
static esp_err_t resources_put_handler(httpd_req_t *req)
{
    cJSON *root = NULL;
    esp_err_t err = http_server_parse_json_body(req, &root);
    if (err != ESP_OK) {
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid JSON body");
    }

    char err_msg[160] = {0};
    err = claw_resource_map_apply_json(root, err_msg, sizeof(err_msg));
    cJSON_Delete(root);

    if (err == ESP_ERR_INVALID_ARG) {
        ESP_LOGW(TAG, "resource map rejected: %s", err_msg);
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST,
                                   err_msg[0] ? err_msg : "Validation failed");
    }
    if (err != ESP_OK) {
        return httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR,
                                   "Failed to save resource map");
    }

    cJSON *resp = cJSON_CreateObject();
    if (!resp) {
        return httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "Out of memory");
    }
    cJSON_AddBoolToObject(resp, "ok", true);
    cJSON_AddBoolToObject(resp, "restart_required", true);
    return http_server_send_json_response(req, resp);
}

esp_err_t http_server_register_resource_map_routes(httpd_handle_t server)
{
    const httpd_uri_t handlers[] = {
        { .uri = "/api/resources", .method = HTTP_GET, .handler = resources_get_handler },
        { .uri = "/api/resources", .method = HTTP_PUT, .handler = resources_put_handler },
    };

    for (size_t i = 0; i < sizeof(handlers) / sizeof(handlers[0]); ++i) {
        esp_err_t err = httpd_register_uri_handler(server, &handlers[i]);
        if (err != ESP_OK) {
            return err;
        }
    }
    return ESP_OK;
}
