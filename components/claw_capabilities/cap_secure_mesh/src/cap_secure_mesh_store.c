/*
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * In-RAM address book of known mesh nodes. A chained hash table living in
 * PSRAM: a fixed array of bucket heads plus a pre-allocated node pool threaded
 * onto a free list (no per-peer malloc). The bucket index is the first byte of
 * the node_id hex string — node_id is a SHA-256 digest, so its leading byte is
 * already uniformly distributed and needs no secondary hashing. Collisions are
 * resolved by chaining. On overflow the least-recently-seen peer is evicted.
 * A single mutex guards every operation.
 */

#include "cap_secure_mesh_internal.h"

#include <stdlib.h>
#include <string.h>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "mbedtls/platform_util.h"

static const char *TAG = "secure_mesh_store";

/* Address book is large (up to ~1000 peers); keep it out of internal RAM. */
#define MESH_STORE_CAPS (MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT)

typedef struct peer_node {
    cap_secure_mesh_peer_t peer;
    struct peer_node      *next; /* chain link, or free-list link when unused */
} peer_node_t;

static struct {
    peer_node_t **buckets;   /* [CAP_SECURE_MESH_HASH_BUCKETS] chain heads */
    peer_node_t  *pool;      /* capacity contiguous nodes */
    peer_node_t  *free_list; /* unused nodes threaded via .next */
    uint16_t capacity;
    uint16_t count;
    SemaphoreHandle_t lock;
} s_store;

static inline void store_lock(void)   { if (s_store.lock) xSemaphoreTake(s_store.lock, portMAX_DELAY); }
static inline void store_unlock(void) { if (s_store.lock) xSemaphoreGive(s_store.lock); }

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return 0;
}

/* Bucket index = first byte of the node_id hex string (0..255). */
static inline unsigned bucket_index(const char *node_id)
{
    return (unsigned)((hex_nibble(node_id[0]) << 4) | hex_nibble(node_id[1]));
}

esp_err_t cap_secure_mesh_store_init(uint16_t max_peers)
{
    if (s_store.pool) {
        return ESP_ERR_INVALID_STATE;
    }
    if (max_peers == 0) {
        max_peers = CAP_SECURE_MESH_MAX_PEERS_DEFAULT;
    }

    s_store.buckets = heap_caps_calloc(CAP_SECURE_MESH_HASH_BUCKETS,
                                       sizeof(peer_node_t *), MESH_STORE_CAPS);
    s_store.pool = heap_caps_calloc(max_peers, sizeof(peer_node_t), MESH_STORE_CAPS);
    if (!s_store.buckets || !s_store.pool) {
        ESP_LOGE(TAG, "PSRAM alloc failed (buckets=%p pool=%p, peers=%u)",
                 s_store.buckets, s_store.pool, (unsigned)max_peers);
        free(s_store.buckets);
        free(s_store.pool);
        s_store.buckets = NULL;
        s_store.pool = NULL;
        return ESP_ERR_NO_MEM;
    }

    s_store.lock = xSemaphoreCreateMutex();
    if (!s_store.lock) {
        free(s_store.buckets);
        free(s_store.pool);
        s_store.buckets = NULL;
        s_store.pool = NULL;
        return ESP_ERR_NO_MEM;
    }

    /* Thread every pool node onto the free list. */
    for (uint16_t i = 0; i + 1 < max_peers; ++i) {
        s_store.pool[i].next = &s_store.pool[i + 1];
    }
    s_store.pool[max_peers - 1].next = NULL;
    s_store.free_list = &s_store.pool[0];

    s_store.capacity = max_peers;
    s_store.count = 0;
    ESP_LOGI(TAG, "address book ready: %u peers, %d buckets (PSRAM)",
             (unsigned)max_peers, CAP_SECURE_MESH_HASH_BUCKETS);
    return ESP_OK;
}

void cap_secure_mesh_store_deinit(void)
{
    if (s_store.lock) {
        vSemaphoreDelete(s_store.lock);
        s_store.lock = NULL;
    }
    free(s_store.buckets);
    free(s_store.pool);
    memset(&s_store, 0, sizeof(s_store));
}

/* Caller holds the lock. Returns the node for node_id, or NULL. */
static peer_node_t *store_find_locked(const char *node_id)
{
    for (peer_node_t *n = s_store.buckets[bucket_index(node_id)]; n; n = n->next) {
        if (strcmp(n->peer.node_id, node_id) == 0) {
            return n;
        }
    }
    return NULL;
}

/* Caller holds the lock. Unlinks and returns the least-recently-seen node,
 * decrementing count. Returns NULL only when the table is empty. */
static peer_node_t *store_evict_oldest_locked(void)
{
    peer_node_t *oldest = NULL, *oldest_prev = NULL;
    unsigned oldest_bucket = 0;

    for (unsigned b = 0; b < CAP_SECURE_MESH_HASH_BUCKETS; ++b) {
        peer_node_t *prev = NULL;
        for (peer_node_t *n = s_store.buckets[b]; n; prev = n, n = n->next) {
            if (!oldest || n->peer.last_seen_ms < oldest->peer.last_seen_ms) {
                oldest = n;
                oldest_prev = prev;
                oldest_bucket = b;
            }
        }
    }
    if (!oldest) {
        return NULL;
    }

    if (oldest_prev) {
        oldest_prev->next = oldest->next;
    } else {
        s_store.buckets[oldest_bucket] = oldest->next;
    }
    oldest->next = NULL;
    s_store.count--;
    ESP_LOGW(TAG, "Address book full (%u), evicting %.16s...",
             (unsigned)s_store.capacity, oldest->peer.node_id);
    return oldest;
}

esp_err_t cap_secure_mesh_store_upsert(const char *node_id, const char *public_key, int64_t now_ms)
{
    if (!node_id || !public_key) {
        return ESP_ERR_INVALID_ARG;
    }
    if (strlen(node_id) < 2 || !s_store.pool) {
        return ESP_ERR_INVALID_STATE;
    }

    store_lock();

    peer_node_t *node = store_find_locked(node_id);
    if (!node) {
        node = s_store.free_list;
        if (node) {
            s_store.free_list = node->next;
        } else {
            node = store_evict_oldest_locked(); /* reuse the evicted slot */
        }
        if (!node) {
            store_unlock();
            return ESP_ERR_NO_MEM;
        }

        unsigned b = bucket_index(node_id);
        node->next = s_store.buckets[b];
        s_store.buckets[b] = node;
        s_store.count++;
        /* Fresh slot (possibly reused from an evicted peer): drop any stale
         * session key so it is re-derived for this new identity. */
        node->peer.aes_ready = false;
        mbedtls_platform_zeroize(node->peer.aes_key, sizeof(node->peer.aes_key));
    }

    strlcpy(node->peer.node_id, node_id, sizeof(node->peer.node_id));
    strlcpy(node->peer.public_key, public_key, sizeof(node->peer.public_key));
    node->peer.last_seen_ms = now_ms;

    store_unlock();
    return ESP_OK;
}

esp_err_t cap_secure_mesh_store_get_aeskey(const char *node_id, uint8_t *out, size_t out_cap)
{
    if (!node_id || !out || out_cap < CAP_SECURE_MESH_AES_KEY_LEN) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!s_store.pool) {
        return ESP_ERR_INVALID_STATE;
    }

    esp_err_t ret = ESP_ERR_NOT_FOUND;
    store_lock();
    peer_node_t *node = store_find_locked(node_id);
    if (node && node->peer.aes_ready) {
        memcpy(out, node->peer.aes_key, CAP_SECURE_MESH_AES_KEY_LEN);
        ret = ESP_OK;
    }
    store_unlock();
    return ret;
}

esp_err_t cap_secure_mesh_store_set_aeskey(const char *node_id, const uint8_t *key, size_t key_len)
{
    if (!node_id || !key || key_len != CAP_SECURE_MESH_AES_KEY_LEN) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!s_store.pool) {
        return ESP_ERR_INVALID_STATE;
    }

    esp_err_t ret = ESP_ERR_NOT_FOUND;
    store_lock();
    peer_node_t *node = store_find_locked(node_id);
    if (node) {
        memcpy(node->peer.aes_key, key, CAP_SECURE_MESH_AES_KEY_LEN);
        node->peer.aes_ready = true;
        ret = ESP_OK;
    }
    store_unlock();
    return ret;
}

size_t cap_secure_mesh_store_count(void)
{
    size_t n;
    store_lock();
    n = s_store.count;
    store_unlock();
    return n;
}

size_t cap_secure_mesh_store_list(cap_secure_mesh_peer_t *out, size_t max)
{
    if (!out || max == 0) {
        return 0;
    }
    store_lock();
    size_t n = 0;
    for (unsigned b = 0; b < CAP_SECURE_MESH_HASH_BUCKETS && n < max; ++b) {
        for (peer_node_t *p = s_store.buckets[b]; p && n < max; p = p->next) {
            out[n++] = p->peer;
        }
    }
    store_unlock();
    return n;
}

esp_err_t cap_secure_mesh_store_get_pubkey(const char *node_id, char *out, size_t out_cap)
{
    if (!node_id || !out || out_cap <= CAP_SECURE_MESH_PUBKEY_HEX_LEN || strlen(node_id) < 2) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!s_store.pool) {
        return ESP_ERR_INVALID_STATE;
    }
    esp_err_t ret = ESP_ERR_NOT_FOUND;
    store_lock();
    peer_node_t *n = store_find_locked(node_id);
    if (n) {
        strlcpy(out, n->peer.public_key, out_cap);
        ret = ESP_OK;
    }
    store_unlock();
    return ret;
}
