/*
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Secure-mesh service (Layer 2A).
 *
 * An always-on FreeRTOS service that owns its own esp-mqtt client (independent
 * of the Lua `mqtt` module). It announces this node's ECC identity on
 * claw/announce, listens permanently for other nodes' announces, verifies each
 * one (SHA-256(public_key) == node_id) and records valid peers in the address
 * book. It also subscribes to the personal mailbox claw/node/<node_id> and, for
 * now, only logs what arrives there (mailbox logic is Layer 2B).
 */

#include "cap_secure_mesh_internal.h"

#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include "cJSON.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "lua_module_ecc.h"
#include "mbedtls/sha256.h"
#include "mqtt_client.h"

static const char *TAG = "secure_mesh";

#define SECURE_MESH_NODE_TOPIC_LEN (sizeof(CAP_SECURE_MESH_TOPIC_NODE_PREFIX) + CAP_SECURE_MESH_NODE_ID_HEX_LEN)
/* {"id":"<64>","pk":"<130>","ts":<digits>} -> ~230 bytes; round up generously. */
#define SECURE_MESH_ANNOUNCE_BUF 320
#define SECURE_MESH_TASK_TICK_MS 1000

typedef struct {
    char *uri;
    char *username;
    char *password;
    char *client_id;
    uint32_t announce_interval_ms;
    uint16_t max_peers;
    uint32_t task_stack_size;
    int task_priority;
    int task_core;
} secure_mesh_settings_t;

static struct {
    bool initialized;
    bool started;
    volatile bool connected;
    volatile bool stop_requested;
    volatile bool announce_pending;   /* set on (re)connect so the task announces promptly */

    secure_mesh_settings_t cfg;

    char node_id[CAP_SECURE_MESH_NODE_ID_HEX_LEN + 1];
    char public_key[CAP_SECURE_MESH_PUBKEY_HEX_LEN + 1];
    char node_topic[SECURE_MESH_NODE_TOPIC_LEN];

    esp_mqtt_client_handle_t client;
    TaskHandle_t task;
} s_mesh;

/* ── Hex helpers ─────────────────────────────────────────────────────── */

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Decode exactly out_len bytes from a 2*out_len hex string. Returns false on
 * any non-hex character or length mismatch. */
static bool hex_to_bytes(const char *hex, size_t out_len, uint8_t *out)
{
    if (!hex || strlen(hex) != out_len * 2) {
        return false;
    }
    for (size_t i = 0; i < out_len; ++i) {
        int hi = hex_nibble(hex[i * 2]);
        int lo = hex_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

static void bytes_to_hex(const uint8_t *in, size_t in_len, char *out)
{
    static const char *digits = "0123456789abcdef";
    for (size_t i = 0; i < in_len; ++i) {
        out[i * 2]     = digits[in[i] >> 4];
        out[i * 2 + 1] = digits[in[i] & 0x0F];
    }
    out[in_len * 2] = '\0';
}

/* ── Announce verification ───────────────────────────────────────────── */

bool cap_secure_mesh_verify_announce(const char *id_hex, const char *pk_hex)
{
    uint8_t pub[65];
    uint8_t hash[32];
    char hash_hex[CAP_SECURE_MESH_NODE_ID_HEX_LEN + 1];

    if (!id_hex || strlen(id_hex) != CAP_SECURE_MESH_NODE_ID_HEX_LEN) {
        return false;
    }
    if (!hex_to_bytes(pk_hex, sizeof(pub), pub)) {
        return false;
    }
    if (pub[0] != 0x04) {  /* uncompressed P-256 point marker */
        return false;
    }
    if (mbedtls_sha256(pub, sizeof(pub), hash, 0) != 0) {
        return false;
    }
    bytes_to_hex(hash, sizeof(hash), hash_hex);
    return strcasecmp(hash_hex, id_hex) == 0;
}

/* ── MQTT publish / handle ───────────────────────────────────────────── */

static void publish_announce(void)
{
    if (!s_mesh.client || !s_mesh.connected) {
        return;
    }
    char *buf = malloc(SECURE_MESH_ANNOUNCE_BUF);
    if (!buf) {
        ESP_LOGE(TAG, "announce: OOM");
        return;
    }
    int n = snprintf(buf, SECURE_MESH_ANNOUNCE_BUF,
                     "{\"id\":\"%s\",\"pk\":\"%s\",\"ts\":%lld}",
                     s_mesh.node_id, s_mesh.public_key, (long long)time(NULL));
    if (n > 0 && n < SECURE_MESH_ANNOUNCE_BUF) {
        esp_mqtt_client_publish(s_mesh.client, CAP_SECURE_MESH_TOPIC_ANNOUNCE, buf, n, 0, false);
        ESP_LOGD(TAG, "announced %.16s...", s_mesh.node_id);
    }
    free(buf);
}

static void handle_announce(const char *payload)
{
    cJSON *root = cJSON_Parse(payload);
    if (!root) {
        ESP_LOGW(TAG, "announce: bad JSON");
        return;
    }
    const cJSON *id = cJSON_GetObjectItemCaseSensitive(root, "id");
    const cJSON *pk = cJSON_GetObjectItemCaseSensitive(root, "pk");
    if (cJSON_IsString(id) && cJSON_IsString(pk)) {
        if (strcmp(id->valuestring, s_mesh.node_id) == 0) {
            goto done;  /* our own announce */
        }
        if (!cap_secure_mesh_verify_announce(id->valuestring, pk->valuestring)) {
            ESP_LOGW(TAG, "announce: hash(pk)!=id, dropping %.16s...", id->valuestring);
            goto done;
        }
        if (cap_secure_mesh_store_upsert(id->valuestring, pk->valuestring,
                                         esp_timer_get_time() / 1000) == ESP_OK) {
            ESP_LOGI(TAG, "peer %.16s... (known=%u)",
                     id->valuestring, (unsigned)cap_secure_mesh_store_count());
        }
    } else {
        ESP_LOGW(TAG, "announce: missing id/pk");
    }
done:
    cJSON_Delete(root);
}

static void handle_mqtt_data(esp_mqtt_event_handle_t event)
{
    /* Topic/payload are not NUL-terminated and large messages arrive in
     * fragments; we only handle single-fragment announces. */
    if (event->current_data_offset != 0 || event->total_data_len != event->data_len) {
        ESP_LOGW(TAG, "ignoring fragmented message (%d/%d bytes)",
                 event->data_len, event->total_data_len);
        return;
    }

    char *topic = malloc(event->topic_len + 1);
    char *payload = malloc(event->data_len + 1);
    if (!topic || !payload) {
        free(topic);
        free(payload);
        return;
    }
    memcpy(topic, event->topic, event->topic_len);
    topic[event->topic_len] = '\0';
    memcpy(payload, event->data, event->data_len);
    payload[event->data_len] = '\0';

    if (strcmp(topic, CAP_SECURE_MESH_TOPIC_ANNOUNCE) == 0) {
        handle_announce(payload);
    } else if (strcmp(topic, s_mesh.node_topic) == 0) {
        /* Layer 2B will process mailbox messages; for now just observe. */
        ESP_LOGI(TAG, "mailbox rx (%d bytes) — handling deferred to 2B", event->data_len);
    }

    free(topic);
    free(payload);
}

static void mqtt_event_handler(void *handler_args, esp_event_base_t base,
                               int32_t event_id, void *event_data)
{
    (void)handler_args;
    (void)base;
    esp_mqtt_event_handle_t event = (esp_mqtt_event_handle_t)event_data;

    switch ((esp_mqtt_event_id_t)event_id) {
    case MQTT_EVENT_CONNECTED:
        s_mesh.connected = true;
        esp_mqtt_client_subscribe(s_mesh.client, CAP_SECURE_MESH_TOPIC_ANNOUNCE, 0);
        esp_mqtt_client_subscribe(s_mesh.client, s_mesh.node_topic, 0);
        s_mesh.announce_pending = true;  /* announce as soon as the task ticks */
        ESP_LOGI(TAG, "connected; subscribed to %s and %s",
                 CAP_SECURE_MESH_TOPIC_ANNOUNCE, s_mesh.node_topic);
        break;
    case MQTT_EVENT_DISCONNECTED:
        s_mesh.connected = false;
        ESP_LOGW(TAG, "disconnected");
        break;
    case MQTT_EVENT_DATA:
        handle_mqtt_data(event);
        break;
    case MQTT_EVENT_ERROR:
        ESP_LOGW(TAG, "mqtt error event");
        break;
    default:
        break;
    }
}

/* ── Announce task ───────────────────────────────────────────────────── */

static void secure_mesh_task(void *arg)
{
    (void)arg;
    int64_t last_announce_ms = 0;

    while (!s_mesh.stop_requested) {
        if (s_mesh.connected) {
            int64_t now = esp_timer_get_time() / 1000;
            if (s_mesh.announce_pending ||
                (now - last_announce_ms) >= (int64_t)s_mesh.cfg.announce_interval_ms) {
                publish_announce();
                last_announce_ms = now;
                s_mesh.announce_pending = false;
            }
        }
        vTaskDelay(pdMS_TO_TICKS(SECURE_MESH_TASK_TICK_MS));
    }

    s_mesh.task = NULL;
    vTaskDelete(NULL);
}

/* ── Settings helpers ────────────────────────────────────────────────── */

static char *dup_or_null(const char *s)
{
    if (!s || !s[0]) {
        return NULL;
    }
    return strdup(s);
}

static void settings_free(void)
{
    free(s_mesh.cfg.uri);
    free(s_mesh.cfg.username);
    free(s_mesh.cfg.password);
    free(s_mesh.cfg.client_id);
    memset(&s_mesh.cfg, 0, sizeof(s_mesh.cfg));
}

/* ── Lifecycle ───────────────────────────────────────────────────────── */

esp_err_t cap_secure_mesh_init(const cap_secure_mesh_config_t *config)
{
    if (s_mesh.initialized) {
        return ESP_ERR_INVALID_STATE;
    }
    if (!config) {
        return ESP_ERR_INVALID_ARG;
    }

    /* Local identity. ensure_identity is safe before the Lua runtime is up. */
    esp_err_t err = lua_module_ecc_ensure_identity();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "ECC identity unavailable: %s", esp_err_to_name(err));
        return err;
    }
    err = lua_module_ecc_get_node_id(s_mesh.node_id, sizeof(s_mesh.node_id));
    if (err != ESP_OK) {
        return err;
    }
    err = lua_module_ecc_get_public_key(s_mesh.public_key, sizeof(s_mesh.public_key));
    if (err != ESP_OK) {
        return err;
    }

    s_mesh.cfg.uri       = dup_or_null(config->broker_uri);
    s_mesh.cfg.username  = dup_or_null(config->username);
    s_mesh.cfg.password  = dup_or_null(config->password);
    s_mesh.cfg.client_id = dup_or_null(config->client_id);
    s_mesh.cfg.announce_interval_ms = config->announce_interval_ms ?
        config->announce_interval_ms : CAP_SECURE_MESH_ANNOUNCE_INTERVAL_MS;
    s_mesh.cfg.max_peers = config->max_peers ? config->max_peers : CAP_SECURE_MESH_MAX_PEERS_DEFAULT;
    s_mesh.cfg.task_stack_size = config->task_stack_size ?
        config->task_stack_size : CAP_SECURE_MESH_TASK_STACK_DEFAULT;
    s_mesh.cfg.task_priority = config->task_priority ? config->task_priority : CAP_SECURE_MESH_TASK_PRIORITY_DEFAULT;
    s_mesh.cfg.task_core = config->task_core;

    snprintf(s_mesh.node_topic, sizeof(s_mesh.node_topic),
             "%s%s", CAP_SECURE_MESH_TOPIC_NODE_PREFIX, s_mesh.node_id);

    err = cap_secure_mesh_store_init(s_mesh.cfg.max_peers);
    if (err != ESP_OK) {
        settings_free();
        return err;
    }

    s_mesh.initialized = true;
    ESP_LOGI(TAG, "init node_id=%.16s... mailbox=%s", s_mesh.node_id, s_mesh.node_topic);
    return ESP_OK;
}

esp_err_t cap_secure_mesh_start(void)
{
    if (!s_mesh.initialized) {
        return ESP_ERR_INVALID_STATE;
    }
    if (s_mesh.started) {
        return ESP_OK;
    }
    if (!s_mesh.cfg.uri) {
        ESP_LOGW(TAG, "no broker configured; service idle");
        return ESP_OK;
    }

    char default_client_id[6 + 16 + 1];
    if (!s_mesh.cfg.client_id) {
        snprintf(default_client_id, sizeof(default_client_id), "claw-%.16s", s_mesh.node_id);
    }

    esp_mqtt_client_config_t cfg = {
        .broker.address.uri = s_mesh.cfg.uri,
        .credentials.username = s_mesh.cfg.username,
        .credentials.authentication.password = s_mesh.cfg.password,
        .credentials.client_id = s_mesh.cfg.client_id ? s_mesh.cfg.client_id : default_client_id,
    };

    s_mesh.client = esp_mqtt_client_init(&cfg);
    if (!s_mesh.client) {
        ESP_LOGE(TAG, "esp_mqtt_client_init failed");
        return ESP_FAIL;
    }

    esp_err_t err = esp_mqtt_client_register_event(s_mesh.client, ESP_EVENT_ANY_ID,
                                                   mqtt_event_handler, NULL);
    if (err != ESP_OK) {
        esp_mqtt_client_destroy(s_mesh.client);
        s_mesh.client = NULL;
        return err;
    }

    s_mesh.stop_requested = false;
    BaseType_t ok = xTaskCreatePinnedToCore(secure_mesh_task, "secure_mesh",
                                            s_mesh.cfg.task_stack_size, NULL,
                                            s_mesh.cfg.task_priority, &s_mesh.task,
                                            s_mesh.cfg.task_core);
    if (ok != pdPASS) {
        esp_mqtt_client_destroy(s_mesh.client);
        s_mesh.client = NULL;
        s_mesh.task = NULL;
        return ESP_ERR_NO_MEM;
    }

    err = esp_mqtt_client_start(s_mesh.client);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "esp_mqtt_client_start failed: %s", esp_err_to_name(err));
        s_mesh.stop_requested = true;
        return err;
    }

    s_mesh.started = true;
    ESP_LOGI(TAG, "started; broker=%s", s_mesh.cfg.uri);
    return ESP_OK;
}

esp_err_t cap_secure_mesh_stop(void)
{
    if (!s_mesh.started) {
        return ESP_OK;
    }
    s_mesh.stop_requested = true;
    while (s_mesh.task) {
        vTaskDelay(pdMS_TO_TICKS(20));
    }
    if (s_mesh.client) {
        esp_mqtt_client_stop(s_mesh.client);
        esp_mqtt_client_destroy(s_mesh.client);
        s_mesh.client = NULL;
    }
    s_mesh.connected = false;
    s_mesh.started = false;
    return ESP_OK;
}

/* ── Inspection ──────────────────────────────────────────────────────── */

esp_err_t cap_secure_mesh_self_node_id(char *buf, size_t buf_len)
{
    if (!buf || buf_len <= CAP_SECURE_MESH_NODE_ID_HEX_LEN) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!s_mesh.initialized) {
        return ESP_ERR_INVALID_STATE;
    }
    strlcpy(buf, s_mesh.node_id, buf_len);
    return ESP_OK;
}

bool cap_secure_mesh_is_connected(void)
{
    return s_mesh.connected;
}

size_t cap_secure_mesh_peer_count(void)
{
    return cap_secure_mesh_store_count();
}

size_t cap_secure_mesh_peer_list(cap_secure_mesh_peer_t *out, size_t max)
{
    return cap_secure_mesh_store_list(out, max);
}
