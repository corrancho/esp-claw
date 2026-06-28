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
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "lua_module_ecc.h"
#include "mbedtls/gcm.h"
#include "mbedtls/hkdf.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"
#include "mqtt_client.h"

static const char *TAG = "secure_mesh";

#define SECURE_MESH_NODE_TOPIC_LEN (sizeof(CAP_SECURE_MESH_TOPIC_NODE_PREFIX) + CAP_SECURE_MESH_NODE_ID_HEX_LEN)
/* {"id":"<64>","pk":"<130>","ts":<digits>} -> ~230 bytes; round up generously. */
#define SECURE_MESH_ANNOUNCE_BUF 320
/* DER ECDSA P-256 sig hex is <=160 chars + NUL; matches ECC_SIG_HEX_MAX. */
#define SECURE_MESH_SIG_HEX_CAP 200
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

/* ── Signed messaging (Layer 2B-core) ────────────────────────────────── */

/* Recent conversation ring (RAM only). */
static struct {
    cap_secure_mesh_recent_t items[CAP_SECURE_MESH_RECENT_MAX];
    int head;   /* next write slot */
    int count;
    SemaphoreHandle_t lock;
} s_recent;

void cap_secure_mesh_recent_add(const char *peer_node_id, uint8_t dir,
                                int64_t ts, const char *preview)
{
    if (!peer_node_id) {
        return;
    }
    if (s_recent.lock) {
        xSemaphoreTake(s_recent.lock, portMAX_DELAY);
    }
    cap_secure_mesh_recent_t *e = &s_recent.items[s_recent.head];
    strlcpy(e->peer_node_id, peer_node_id, sizeof(e->peer_node_id));
    e->dir = dir;
    e->ts = ts;
    strlcpy(e->preview, preview ? preview : "", sizeof(e->preview));
    s_recent.head = (s_recent.head + 1) % CAP_SECURE_MESH_RECENT_MAX;
    if (s_recent.count < CAP_SECURE_MESH_RECENT_MAX) {
        s_recent.count++;
    }
    if (s_recent.lock) {
        xSemaphoreGive(s_recent.lock);
    }
}

size_t cap_secure_mesh_recent_list(cap_secure_mesh_recent_t *out, size_t max)
{
    if (!out || max == 0) {
        return 0;
    }
    if (s_recent.lock) {
        xSemaphoreTake(s_recent.lock, portMAX_DELAY);
    }
    size_t n = 0;
    for (int i = 0; i < s_recent.count && n < max; ++i) {
        int idx = (s_recent.head - 1 - i + 2 * CAP_SECURE_MESH_RECENT_MAX)
                  % CAP_SECURE_MESH_RECENT_MAX;
        out[n++] = s_recent.items[idx];
    }
    if (s_recent.lock) {
        xSemaphoreGive(s_recent.lock);
    }
    return n;
}

/* ── Anti-replay nonce cache (RAM only) ──────────────────────────────────
 * Remembers nonces of authentic, in-window messages so a captured-and-resent
 * envelope is rejected the second time. Entries expire by *local uptime*, not
 * wall-clock, so dedup keeps working before NTP has synced and never depends on
 * the sender's timestamp. Window length reuses CAP_SECURE_MESH_TS_WINDOW_S. */
typedef struct {
    char    nonce[CAP_SECURE_MESH_NONCE_HEX_LEN + 1];
    int64_t recv_uptime_ms;   /* esp_timer_get_time()/1000 at acceptance */
    bool    used;
} mesh_nonce_entry_t;

static struct {
    mesh_nonce_entry_t items[CAP_SECURE_MESH_NONCE_CACHE_MAX];
    SemaphoreHandle_t  lock;
} s_nonce;

/* Single O(N) pass over the small cache: evict expired entries, detect a
 * duplicate, and otherwise record the nonce. Returns true when the nonce must
 * be rejected — either a replay (already seen, in window) or the cache is full
 * of live nonces (treated as a flood). N = CAP_SECURE_MESH_NONCE_CACHE_MAX. */
static bool nonce_is_replay(const char *nonce)
{
    const int64_t now_ms = esp_timer_get_time() / 1000;
    const int64_t window_ms = (int64_t)CAP_SECURE_MESH_TS_WINDOW_S * 1000;
    int free_slot = -1;
    bool replay = false;

    if (!nonce) {
        return true;
    }
    if (s_nonce.lock) {
        xSemaphoreTake(s_nonce.lock, portMAX_DELAY);
    }

    for (int i = 0; i < CAP_SECURE_MESH_NONCE_CACHE_MAX; ++i) {
        mesh_nonce_entry_t *e = &s_nonce.items[i];
        if (e->used && (now_ms - e->recv_uptime_ms) > window_ms) {
            e->used = false;   /* expired: self-cleaning, no background task */
        }
        if (e->used) {
            if (strcmp(e->nonce, nonce) == 0) {
                replay = true;
                break;         /* duplicate within window */
            }
        } else if (free_slot < 0) {
            free_slot = i;     /* remember first reusable slot */
        }
    }

    if (!replay) {
        if (free_slot >= 0) {
            mesh_nonce_entry_t *e = &s_nonce.items[free_slot];
            strlcpy(e->nonce, nonce, sizeof(e->nonce));
            e->recv_uptime_ms = now_ms;
            e->used = true;
        } else {
            replay = true;     /* cache full of live nonces: fail-safe reject */
        }
    }

    if (s_nonce.lock) {
        xSemaphoreGive(s_nonce.lock);
    }
    return replay;
}

/* Build the canonical signed string into a fresh heap buffer. With iv==NULL it
 * is the v1 form "v|from|to|ts|nonce|body"; with a non-NULL iv it is the v2 form
 * "v|from|to|ts|nonce|iv|body" (body being the encrypted hex). Both peers build
 * the identical string from the typed fields. Returns NULL on OOM; *out_len gets
 * the string length. */
static char *build_canonical(int v, const char *from, const char *to,
                             long long ts, const char *nonce, const char *iv,
                             const char *body, size_t *out_len)
{
    size_t blen = body ? strlen(body) : 0;
    size_t ivlen = iv ? strlen(iv) : 0;
    size_t cap = 24 + 64 + 64 + CAP_SECURE_MESH_NONCE_HEX_LEN + ivlen + blen + 8;
    char *s = malloc(cap);
    if (!s) {
        return NULL;
    }
    int n;
    if (iv) {
        n = snprintf(s, cap, "%d|%s|%s|%lld|%s|%s|%s",
                     v, from, to, ts, nonce, iv, body ? body : "");
    } else {
        n = snprintf(s, cap, "%d|%s|%s|%lld|%s|%s",
                     v, from, to, ts, nonce, body ? body : "");
    }
    if (n < 0 || (size_t)n >= cap) {
        free(s);
        return NULL;
    }
    if (out_len) {
        *out_len = (size_t)n;
    }
    return s;
}

/* ── Layer 3: per-peer key derivation + AES-256-GCM ──────────────────────── */

/* Fetch (or lazily derive and cache) the AES-256 session key for a peer.
 * key = HKDF-SHA256(ECDH(our_priv, peer_pub)). The ECDH secret is computed once
 * per peer and the derived key cached in the address book; later messages reuse
 * it. out must hold CAP_SECURE_MESH_AES_KEY_LEN bytes. */
static esp_err_t peer_aes_key(const char *peer_node_id, uint8_t *out_key)
{
    if (cap_secure_mesh_store_get_aeskey(peer_node_id, out_key,
                                         CAP_SECURE_MESH_AES_KEY_LEN) == ESP_OK) {
        return ESP_OK;   /* cache hit */
    }

    char peer_pub[CAP_SECURE_MESH_PUBKEY_HEX_LEN + 1];
    if (cap_secure_mesh_store_get_pubkey(peer_node_id, peer_pub, sizeof(peer_pub)) != ESP_OK) {
        return ESP_ERR_NOT_FOUND;
    }

    uint8_t shared[CAP_SECURE_MESH_AES_KEY_LEN];   /* 32B ECDH X coordinate */
    esp_err_t err = lua_module_ecc_ecdh(peer_pub, shared, sizeof(shared));
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "ecdh failed for %.16s...: %s", peer_node_id, esp_err_to_name(err));
        return err;
    }

    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    int mret = mbedtls_hkdf(md, NULL, 0, shared, sizeof(shared),
                            (const uint8_t *)CAP_SECURE_MESH_HKDF_INFO,
                            strlen(CAP_SECURE_MESH_HKDF_INFO),
                            out_key, CAP_SECURE_MESH_AES_KEY_LEN);
    mbedtls_platform_zeroize(shared, sizeof(shared));
    if (mret != 0) {
        ESP_LOGE(TAG, "hkdf: -0x%04X", (unsigned)-mret);
        return ESP_FAIL;
    }

    cap_secure_mesh_store_set_aeskey(peer_node_id, out_key, CAP_SECURE_MESH_AES_KEY_LEN);
    return ESP_OK;
}

/* AES-256-GCM seal: ct||tag written to out (caller sizes it >= pt_len+16).
 * *out_len = pt_len + CAP_SECURE_MESH_GCM_TAG_LEN. */
static esp_err_t aes_gcm_seal(const uint8_t *key, const uint8_t *iv,
                              const uint8_t *pt, size_t pt_len,
                              uint8_t *out, size_t *out_len)
{
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    esp_err_t ret = ESP_FAIL;

    if (mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key,
                           CAP_SECURE_MESH_AES_KEY_LEN * 8) != 0) {
        goto out;
    }
    if (mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, pt_len,
                                  iv, CAP_SECURE_MESH_GCM_IV_LEN,
                                  NULL, 0, pt, out,
                                  CAP_SECURE_MESH_GCM_TAG_LEN,
                                  out + pt_len) != 0) {
        goto out;
    }
    *out_len = pt_len + CAP_SECURE_MESH_GCM_TAG_LEN;
    ret = ESP_OK;
out:
    mbedtls_gcm_free(&gcm);
    return ret;
}

/* AES-256-GCM open: in holds ct||tag (in_len includes the 16-byte tag). Writes
 * the plaintext to out (caller sizes it >= in_len-16). Returns ESP_FAIL when the
 * tag does not verify (tampering or wrong key). */
static esp_err_t aes_gcm_open(const uint8_t *key, const uint8_t *iv,
                              const uint8_t *in, size_t in_len,
                              uint8_t *out, size_t *out_len)
{
    if (in_len < CAP_SECURE_MESH_GCM_TAG_LEN) {
        return ESP_ERR_INVALID_ARG;
    }
    size_t ct_len = in_len - CAP_SECURE_MESH_GCM_TAG_LEN;
    const uint8_t *tag = in + ct_len;

    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    esp_err_t ret = ESP_FAIL;

    if (mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key,
                           CAP_SECURE_MESH_AES_KEY_LEN * 8) != 0) {
        goto out;
    }
    if (mbedtls_gcm_auth_decrypt(&gcm, ct_len,
                                 iv, CAP_SECURE_MESH_GCM_IV_LEN,
                                 NULL, 0, tag, CAP_SECURE_MESH_GCM_TAG_LEN,
                                 in, out) != 0) {
        goto out;   /* tag mismatch */
    }
    *out_len = ct_len;
    ret = ESP_OK;
out:
    mbedtls_gcm_free(&gcm);
    return ret;
}

static void gen_nonce_hex(char *out)
{
    uint8_t b[CAP_SECURE_MESH_NONCE_BYTES];
    static const char *hx = "0123456789abcdef";
    esp_fill_random(b, sizeof(b));
    for (int i = 0; i < CAP_SECURE_MESH_NONCE_BYTES; ++i) {
        out[i * 2]     = hx[b[i] >> 4];
        out[i * 2 + 1] = hx[b[i] & 0x0F];
    }
    out[CAP_SECURE_MESH_NONCE_HEX_LEN] = '\0';
}

esp_err_t cap_secure_mesh_send(const char *to_node_id, const char *body)
{
    if (!to_node_id || strlen(to_node_id) != CAP_SECURE_MESH_NODE_ID_HEX_LEN || !body) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!s_mesh.started || !s_mesh.client || !s_mesh.connected) {
        return ESP_ERR_INVALID_STATE;
    }

    /* v2: derive (or reuse) the per-peer key. Requires the peer's pubkey, so the
     * recipient must be known (announced) before we can encrypt to it. */
    uint8_t key[CAP_SECURE_MESH_AES_KEY_LEN];
    esp_err_t err = peer_aes_key(to_node_id, key);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "send: no session key for %.16s... (peer unknown?)", to_node_id);
        mbedtls_platform_zeroize(key, sizeof(key));
        return err;
    }

    int64_t ts = time(NULL);
    char nonce[CAP_SECURE_MESH_NONCE_HEX_LEN + 1];
    gen_nonce_hex(nonce);

    /* Fresh 12-byte IV per message (independent of the anti-replay nonce). */
    uint8_t iv[CAP_SECURE_MESH_GCM_IV_LEN];
    char iv_hex[CAP_SECURE_MESH_GCM_IV_HEX_LEN + 1];
    esp_fill_random(iv, sizeof(iv));
    bytes_to_hex(iv, sizeof(iv), iv_hex);

    /* Seal the body: ct||tag, then hex-encode for the JSON "body" field. */
    size_t body_len = strlen(body);
    size_t sealed_len = 0;
    uint8_t *sealed = malloc(body_len + CAP_SECURE_MESH_GCM_TAG_LEN);
    char *enc_hex = malloc((body_len + CAP_SECURE_MESH_GCM_TAG_LEN) * 2 + 1);
    if (!sealed || !enc_hex) {
        free(sealed); free(enc_hex);
        mbedtls_platform_zeroize(key, sizeof(key));
        return ESP_ERR_NO_MEM;
    }
    err = aes_gcm_seal(key, iv, (const uint8_t *)body, body_len, sealed, &sealed_len);
    mbedtls_platform_zeroize(key, sizeof(key));
    if (err != ESP_OK) {
        free(sealed); free(enc_hex);
        ESP_LOGE(TAG, "send: gcm seal failed");
        return err;
    }
    bytes_to_hex(sealed, sealed_len, enc_hex);
    free(sealed);

    size_t canon_len = 0;
    char *canon = build_canonical(CAP_SECURE_MESH_MSG_VERSION_ENC, s_mesh.node_id,
                                  to_node_id, (long long)ts, nonce, iv_hex, enc_hex, &canon_len);
    if (!canon) {
        free(enc_hex);
        return ESP_ERR_NO_MEM;
    }

    char sig_hex[SECURE_MESH_SIG_HEX_CAP];
    err = lua_module_ecc_sign((const uint8_t *)canon, canon_len, sig_hex, sizeof(sig_hex));
    free(canon);
    if (err != ESP_OK) {
        free(enc_hex);
        ESP_LOGE(TAG, "send: sign failed: %s", esp_err_to_name(err));
        return err;
    }

    cJSON *root = cJSON_CreateObject();
    if (!root) {
        free(enc_hex);
        return ESP_ERR_NO_MEM;
    }
    cJSON_AddNumberToObject(root, "v", CAP_SECURE_MESH_MSG_VERSION_ENC);
    cJSON_AddStringToObject(root, "from", s_mesh.node_id);
    cJSON_AddStringToObject(root, "to", to_node_id);
    cJSON_AddNumberToObject(root, "ts", (double)ts);
    cJSON_AddStringToObject(root, "nonce", nonce);
    cJSON_AddStringToObject(root, "iv", iv_hex);
    cJSON_AddStringToObject(root, "body", enc_hex);
    cJSON_AddStringToObject(root, "sig", sig_hex);
    free(enc_hex);
    char *json = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (!json) {
        return ESP_ERR_NO_MEM;
    }

    char topic[SECURE_MESH_NODE_TOPIC_LEN];
    snprintf(topic, sizeof(topic), "%s%s", CAP_SECURE_MESH_TOPIC_NODE_PREFIX, to_node_id);
    int mid = esp_mqtt_client_publish(s_mesh.client, topic, json, 0, 0, false);
    free(json);
    if (mid < 0) {
        return ESP_FAIL;
    }

    /* Recent ring stores our own plaintext for the local conversation view. */
    cap_secure_mesh_recent_add(to_node_id, CAP_SECURE_MESH_DIR_OUT, ts, body);
    ESP_LOGI(TAG, "sent encrypted msg to %.16s...", to_node_id);
    return ESP_OK;
}

/* Verify and accept (or drop) an incoming personal-mailbox message. */
static void handle_mailbox(const char *payload)
{
    cJSON *root = cJSON_Parse(payload);
    if (!root) {
        ESP_LOGW(TAG, "mailbox: bad JSON");
        return;
    }

    const cJSON *jv     = cJSON_GetObjectItemCaseSensitive(root, "v");
    const cJSON *jfrom  = cJSON_GetObjectItemCaseSensitive(root, "from");
    const cJSON *jto    = cJSON_GetObjectItemCaseSensitive(root, "to");
    const cJSON *jts    = cJSON_GetObjectItemCaseSensitive(root, "ts");
    const cJSON *jnonce = cJSON_GetObjectItemCaseSensitive(root, "nonce");
    const cJSON *jiv    = cJSON_GetObjectItemCaseSensitive(root, "iv");
    const cJSON *jbody  = cJSON_GetObjectItemCaseSensitive(root, "body");
    const cJSON *jsig   = cJSON_GetObjectItemCaseSensitive(root, "sig");
    char *plain = NULL;   /* decrypted v2 body, freed at done */

    if (!cJSON_IsNumber(jv) || !cJSON_IsString(jfrom) || !cJSON_IsString(jto) ||
        !cJSON_IsNumber(jts) || !cJSON_IsString(jnonce) || !cJSON_IsString(jbody) ||
        !cJSON_IsString(jsig)) {
        ESP_LOGW(TAG, "mailbox: missing/invalid fields");
        goto done;
    }
    /* Accept clear-text v1 and encrypted v2 (compat during development). */
    bool encrypted = (jv->valueint == CAP_SECURE_MESH_MSG_VERSION_ENC);
    if (jv->valueint != CAP_SECURE_MESH_MSG_VERSION && !encrypted) {
        ESP_LOGW(TAG, "mailbox: unsupported version %d", jv->valueint);
        goto done;
    }
    /* v2 carries the GCM IV; it is part of the signed canonical string. */
    if (encrypted && !cJSON_IsString(jiv)) {
        ESP_LOGW(TAG, "mailbox: v2 message missing iv, dropping");
        goto done;
    }
    if (strcmp(jto->valuestring, s_mesh.node_id) != 0) {
        ESP_LOGD(TAG, "mailbox: not addressed to us, dropping");
        goto done;
    }

    /* Sender must be known so we have their public key to verify. */
    char pubkey[CAP_SECURE_MESH_PUBKEY_HEX_LEN + 1];
    if (cap_secure_mesh_store_get_pubkey(jfrom->valuestring, pubkey, sizeof(pubkey)) != ESP_OK) {
        ESP_LOGW(TAG, "mailbox: unknown sender %.16s..., dropping", jfrom->valuestring);
        goto done;
    }

    int64_t ts = (int64_t)jts->valuedouble;
    size_t canon_len = 0;
    char *canon = build_canonical(jv->valueint, jfrom->valuestring, jto->valuestring,
                                  (long long)ts, jnonce->valuestring,
                                  encrypted ? jiv->valuestring : NULL,
                                  jbody->valuestring, &canon_len);
    if (!canon) {
        goto done;
    }
    bool valid = false;
    lua_module_ecc_verify((const uint8_t *)canon, canon_len, jsig->valuestring, pubkey, &valid);
    free(canon);
    if (!valid) {
        ESP_LOGW(TAG, "mailbox: bad signature from %.16s..., dropping", jfrom->valuestring);
        goto done;
    }

    /* Loose timestamp check; skip when the local clock is clearly unset (no
     * SNTP yet) — nonce dedup below still protects against replay. */
    int64_t now = time(NULL);
    if (now >= 1600000000) {
        int64_t skew = now - ts;
        if (skew < 0) {
            skew = -skew;
        }
        if (skew > CAP_SECURE_MESH_TS_WINDOW_S) {
            ESP_LOGW(TAG, "mailbox: ts out of window (%lld s), dropping", (long long)skew);
            goto done;
        }
    } else {
        ESP_LOGD(TAG, "mailbox: local clock unsynced, skipping ts check");
    }

    /* Anti-replay: reject an authentic envelope whose nonce we have already
     * accepted within the window. Works regardless of NTP (uptime-based). */
    if (nonce_is_replay(jnonce->valuestring)) {
        ESP_LOGW(TAG, "mailbox: replay/duplicate nonce from %.16s..., dropping", jfrom->valuestring);
        goto done;
    }

    /* Confidentiality (v2): decrypt only after authenticity + replay checks
     * pass. body = hex(ciphertext || 16-byte GCM tag); iv travels in clear. */
    const char *body_plain = jbody->valuestring;
    if (encrypted) {
        size_t enc_hex_len = strlen(jbody->valuestring);
        uint8_t iv[CAP_SECURE_MESH_GCM_IV_LEN];
        if (enc_hex_len % 2 != 0 ||
            (enc_hex_len / 2) < CAP_SECURE_MESH_GCM_TAG_LEN ||
            !hex_to_bytes(jiv->valuestring, CAP_SECURE_MESH_GCM_IV_LEN, iv)) {
            ESP_LOGW(TAG, "mailbox: malformed iv/body, dropping");
            goto done;
        }
        size_t enc_len = enc_hex_len / 2;
        uint8_t *enc = malloc(enc_len);
        plain = malloc(enc_len - CAP_SECURE_MESH_GCM_TAG_LEN + 1);
        uint8_t key[CAP_SECURE_MESH_AES_KEY_LEN];
        if (!enc || !plain) {
            free(enc);
            goto done;
        }
        if (!hex_to_bytes(jbody->valuestring, enc_len, enc)) {
            free(enc);
            ESP_LOGW(TAG, "mailbox: body not hex, dropping");
            goto done;
        }
        esp_err_t kerr = peer_aes_key(jfrom->valuestring, key);
        size_t plain_len = 0;
        esp_err_t derr = (kerr == ESP_OK)
                       ? aes_gcm_open(key, iv, enc, enc_len, (uint8_t *)plain, &plain_len)
                       : kerr;
        mbedtls_platform_zeroize(key, sizeof(key));
        free(enc);
        if (derr != ESP_OK) {
            ESP_LOGW(TAG, "mailbox: decrypt/auth failed from %.16s..., dropping", jfrom->valuestring);
            goto done;
        }
        plain[plain_len] = '\0';
        body_plain = plain;
    }

    ESP_LOGI(TAG, "msg from %.16s...: %s", jfrom->valuestring, body_plain);
    cap_secure_mesh_recent_add(jfrom->valuestring, CAP_SECURE_MESH_DIR_IN, ts, body_plain);

done:
    free(plain);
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
        handle_mailbox(payload);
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

    if (!s_recent.lock) {
        s_recent.lock = xSemaphoreCreateMutex();
    }
    if (!s_nonce.lock) {
        s_nonce.lock = xSemaphoreCreateMutex();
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
