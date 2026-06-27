/*
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "http_server_priv.h"

#if CONFIG_APP_CLAW_CAP_SECURE_MESH
#include <stdlib.h>

#include "cap_secure_mesh.h"
#include "esp_heap_caps.h"
#include "esp_timer.h"
#endif

/* Cap the response well below the address-book capacity (up to ~1000 peers):
 * a web list does not need every node and the JSON stays small. */
#define MESH_API_MAX_PEERS 256
/* A peer is "online" if its last announce is no older than this. Three times
 * the 60 s announce interval, so a node must miss three announces to drop. */
#define MESH_ONLINE_THRESHOLD_MS 180000

static esp_err_t mesh_peers_handler(httpd_req_t *req)
{
    cJSON *root = cJSON_CreateObject();
    if (!root) {
        httpd_resp_send_500(req);
        return ESP_ERR_NO_MEM;
    }
    cJSON *arr = cJSON_AddArrayToObject(root, "peers");
    int total = 0;
    int online = 0;

#if CONFIG_APP_CLAW_CAP_SECURE_MESH
    total = (int)cap_secure_mesh_peer_count();
    size_t want = (size_t)total > MESH_API_MAX_PEERS ? MESH_API_MAX_PEERS : (size_t)total;
    if (arr && want > 0) {
        cap_secure_mesh_peer_t *peers =
            heap_caps_malloc(want * sizeof(*peers), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        if (!peers) {
            peers = malloc(want * sizeof(*peers));
        }
        if (peers) {
            size_t n = cap_secure_mesh_peer_list(peers, want);
            int64_t now_ms = esp_timer_get_time() / 1000;
            for (size_t i = 0; i < n; ++i) {
                int64_t age = now_ms - peers[i].last_seen_ms;
                if (age < 0) {
                    age = 0;
                }
                bool is_online = age <= MESH_ONLINE_THRESHOLD_MS;
                if (is_online) {
                    online++;
                }
                cJSON *p = cJSON_CreateObject();
                if (p) {
                    http_server_json_add_string(p, "node_id", peers[i].node_id);
                    cJSON_AddNumberToObject(p, "age_ms", (double)age);
                    cJSON_AddBoolToObject(p, "online", is_online);
                    cJSON_AddItemToArray(arr, p);
                }
            }
            free(peers);
        }
    }
#endif
    (void)arr;

    cJSON_AddNumberToObject(root, "total", total);
    cJSON_AddNumberToObject(root, "online", online);
    return http_server_send_json_response(req, root);
}

esp_err_t http_server_register_mesh_routes(httpd_handle_t server)
{
    const httpd_uri_t handler = {
        .uri = "/api/mesh/peers",
        .method = HTTP_GET,
        .handler = mesh_peers_handler,
    };
    return httpd_register_uri_handler(server, &handler);
}
