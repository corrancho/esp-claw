/*
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * lua_module_ecc — Layer 1: device cryptographic identity
 *
 * Provides ECDSA P-256 (secp256r1) key generation, persistent storage in NVS,
 * a stable node_id derived from the public key, and sign/verify operations.
 *
 * The private key is NEVER exposed to Lua or printed in logs.
 * Encryption (ECDH/AES) is Layer 2 and is not implemented here.
 *
 * Key format (public):
 *   Uncompressed P-256 point: 04 || x(32) || y(32) = 65 bytes, 130 hex chars.
 * Signature format:
 *   DER-encoded ECDSA P-256 signature, up to 72 bytes, returned as hex string.
 * node_id:
 *   SHA-256 of the 65-byte uncompressed public key = 32 bytes = 64 hex chars.
 *   Tip: for MQTT topics truncate to the first 16 chars (8 bytes of entropy).
 *
 * NVS namespace : "ecc_id"
 *   Key "priv_raw" : 32-byte raw private scalar (big-endian)
 *   Key "pub_raw"  : 65-byte uncompressed public key
 */

#include "lua_module_ecc.h"

#include <stdlib.h>
#include <string.h>
#include <stdbool.h>

#include "freertos/FreeRTOS.h"
#include "esp_err.h"
#include "esp_log.h"
#include "nvs_flash.h"
#include "nvs.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/entropy.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"
#include "lauxlib.h"
#include "cap_lua.h"

static const char *TAG = "lua_ecc";

/* ── NVS ──────────────────────────────────────────────────────────────── */
#define ECC_NVS_NAMESPACE   "ecc_id"    /* ≤15 chars */
#define ECC_NVS_KEY_PRIV    "priv_raw"  /* 32-byte raw P-256 private scalar   */
#define ECC_NVS_KEY_PUB     "pub_raw"   /* 65-byte uncompressed P-256 pub key  */

/* ── Sizes ────────────────────────────────────────────────────────────── */
#define ECC_PRIV_RAW_LEN    32
#define ECC_PUB_RAW_LEN     65          /* 04 || x(32) || y(32)               */
#define ECC_PUB_HEX_LEN     (ECC_PUB_RAW_LEN * 2)         /* 130             */
#define ECC_NODE_ID_LEN     32          /* SHA-256 output bytes               */
#define ECC_NODE_ID_HEX_LEN (ECC_NODE_ID_LEN * 2)         /* 64              */
#define ECC_SIG_DER_MAX     80          /* DER ECDSA P-256 ≤72; 80 w/ margin  */
#define ECC_SIG_HEX_MAX     (ECC_SIG_DER_MAX * 2 + 1)

/* ── Module RAM cache (public info only) ─────────────────────────────── */
static bool    s_loaded            = false;
static uint8_t s_pub_raw[ECC_PUB_RAW_LEN];
static uint8_t s_node_id[ECC_NODE_ID_LEN];
static char    s_node_id_hex[ECC_NODE_ID_HEX_LEN + 1];

/* ══════════════════════════════════════════════════════════════════════
 * Helpers
 * ══════════════════════════════════════════════════════════════════════ */

static void bytes_to_hex(const uint8_t *src, size_t len, char *hex, size_t hex_size)
{
    static const char kHex[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < len && (i * 2 + 2) < hex_size; i++) {
        hex[i * 2]     = kHex[(src[i] >> 4) & 0xfu];
        hex[i * 2 + 1] = kHex[src[i] & 0xfu];
    }
    hex[i * 2] = '\0';
}

static esp_err_t hex_to_bytes(const char *hex, size_t hex_len,
                               uint8_t *out, size_t out_len)
{
    size_t byte_len = hex_len / 2;
    if (hex_len % 2 != 0 || byte_len > out_len) {
        return ESP_ERR_INVALID_ARG;
    }
    for (size_t i = 0; i < byte_len; i++) {
        uint8_t hi, lo;
        char h = hex[i * 2], l = hex[i * 2 + 1];
        if      (h >= '0' && h <= '9') hi = (uint8_t)(h - '0');
        else if (h >= 'a' && h <= 'f') hi = (uint8_t)(h - 'a' + 10);
        else if (h >= 'A' && h <= 'F') hi = (uint8_t)(h - 'A' + 10);
        else return ESP_ERR_INVALID_ARG;
        if      (l >= '0' && l <= '9') lo = (uint8_t)(l - '0');
        else if (l >= 'a' && l <= 'f') lo = (uint8_t)(l - 'a' + 10);
        else if (l >= 'A' && l <= 'F') lo = (uint8_t)(l - 'A' + 10);
        else return ESP_ERR_INVALID_ARG;
        out[i] = (hi << 4u) | lo;
    }
    return ESP_OK;
}

/** Update the in-RAM public key and node_id cache. */
static void ecc_update_cache(const uint8_t *pub_raw)
{
    memcpy(s_pub_raw, pub_raw, ECC_PUB_RAW_LEN);
    mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
               s_pub_raw, ECC_PUB_RAW_LEN, s_node_id);
    bytes_to_hex(s_node_id, ECC_NODE_ID_LEN, s_node_id_hex, sizeof(s_node_id_hex));
    s_loaded = true;
}

/* ══════════════════════════════════════════════════════════════════════
 * Core operations
 * ══════════════════════════════════════════════════════════════════════ */

/** Load public key from NVS and populate the RAM cache. */
static esp_err_t ecc_load_from_nvs(void)
{
    nvs_handle_t nvs;
    uint8_t      pub_raw[ECC_PUB_RAW_LEN];
    size_t       pub_len = sizeof(pub_raw);

    esp_err_t ret = nvs_open(ECC_NVS_NAMESPACE, NVS_READONLY, &nvs);
    if (ret != ESP_OK) {
        return ret;  /* ESP_ERR_NVS_NOT_FOUND when namespace absent */
    }
    ret = nvs_get_blob(nvs, ECC_NVS_KEY_PUB, pub_raw, &pub_len);
    nvs_close(nvs);
    if (ret != ESP_OK) {
        return ret;
    }
    if (pub_len != ECC_PUB_RAW_LEN || pub_raw[0] != 0x04) {
        ESP_LOGE(TAG, "NVS: unexpected pub key (len=%u lead=0x%02x)",
                 (unsigned)pub_len, pub_raw[0]);
        return ESP_ERR_INVALID_STATE;
    }
    ecc_update_cache(pub_raw);
    ESP_LOGI(TAG, "Identity loaded from NVS, node_id=%.16s...", s_node_id_hex);
    return ESP_OK;
}

/**
 * Generate a new P-256 key pair, persist it to NVS, and populate the RAM cache.
 * entropy and ctr_drbg are heap-allocated to avoid large stack frames.
 */
static esp_err_t ecc_generate_and_save(void)
{
    esp_err_t  ret       = ESP_OK;
    int        mret      = 0;
    uint8_t   *priv_raw  = NULL;
    uint8_t    pub_raw[ECC_PUB_RAW_LEN];
    size_t     pub_olen  = 0;
    nvs_handle_t nvs     = 0;
    bool         nvs_opened = false;

    mbedtls_entropy_context  *entropy  = NULL;
    mbedtls_ctr_drbg_context *ctr_drbg = NULL;
    mbedtls_ecdsa_context     ctx;

    mbedtls_ecdsa_init(&ctx);

    entropy  = malloc(sizeof(mbedtls_entropy_context));
    ctr_drbg = malloc(sizeof(mbedtls_ctr_drbg_context));
    priv_raw = malloc(ECC_PRIV_RAW_LEN);
    if (!entropy || !ctr_drbg || !priv_raw) {
        ret = ESP_ERR_NO_MEM;
        goto cleanup;
    }
    mbedtls_entropy_init(entropy);
    mbedtls_ctr_drbg_init(ctr_drbg);

    mret = mbedtls_ctr_drbg_seed(ctr_drbg, mbedtls_entropy_func, entropy,
                                  (const uint8_t *)"ecc_gen", 7);
    if (mret != 0) {
        ESP_LOGE(TAG, "ctr_drbg_seed: -0x%04X", (unsigned)-mret);
        ret = ESP_FAIL;
        goto cleanup;
    }

    /* Generate secp256r1 key pair */
    mret = mbedtls_ecdsa_genkey(&ctx, MBEDTLS_ECP_DP_SECP256R1,
                                 mbedtls_ctr_drbg_random, ctr_drbg);
    if (mret != 0) {
        ESP_LOGE(TAG, "ecdsa_genkey: -0x%04X", (unsigned)-mret);
        ret = ESP_FAIL;
        goto cleanup;
    }

    /* Export 32-byte private scalar (big-endian) — stored only in NVS */
    mret = mbedtls_mpi_write_binary(&ctx.MBEDTLS_PRIVATE(d),
                                     priv_raw, ECC_PRIV_RAW_LEN);
    if (mret != 0) {
        ESP_LOGE(TAG, "mpi_write_binary: -0x%04X", (unsigned)-mret);
        ret = ESP_FAIL;
        goto cleanup;
    }

    /* Export uncompressed public key: 04 || x(32) || y(32) */
    mret = mbedtls_ecp_point_write_binary(&ctx.MBEDTLS_PRIVATE(grp),
                                           &ctx.MBEDTLS_PRIVATE(Q),
                                           MBEDTLS_ECP_PF_UNCOMPRESSED,
                                           &pub_olen, pub_raw, sizeof(pub_raw));
    if (mret != 0 || pub_olen != ECC_PUB_RAW_LEN) {
        ESP_LOGE(TAG, "point_write_binary: -0x%04X olen=%u",
                 (unsigned)-mret, (unsigned)pub_olen);
        ret = ESP_FAIL;
        goto cleanup;
    }

    /* Persist both keys to NVS */
    ret = nvs_open(ECC_NVS_NAMESPACE, NVS_READWRITE, &nvs);
    if (ret != ESP_OK) {
        ESP_LOGE(TAG, "nvs_open: %s", esp_err_to_name(ret));
        goto cleanup;
    }
    nvs_opened = true;

    ret = nvs_set_blob(nvs, ECC_NVS_KEY_PRIV, priv_raw, ECC_PRIV_RAW_LEN);
    if (ret == ESP_OK) {
        ret = nvs_set_blob(nvs, ECC_NVS_KEY_PUB, pub_raw, ECC_PUB_RAW_LEN);
    }
    if (ret == ESP_OK) {
        ret = nvs_commit(nvs);
    }
    if (ret != ESP_OK) {
        ESP_LOGE(TAG, "nvs write: %s", esp_err_to_name(ret));
        goto cleanup;
    }

    ecc_update_cache(pub_raw);
    ESP_LOGI(TAG, "New identity generated, node_id=%.16s...", s_node_id_hex);

cleanup:
    if (nvs_opened) {
        nvs_close(nvs);
    }
    if (priv_raw) {
        mbedtls_platform_zeroize(priv_raw, ECC_PRIV_RAW_LEN);
        free(priv_raw);
    }
    mbedtls_ecdsa_free(&ctx);
    if (ctr_drbg) {
        mbedtls_ctr_drbg_free(ctr_drbg);
        free(ctr_drbg);
    }
    if (entropy) {
        mbedtls_entropy_free(entropy);
        free(entropy);
    }
    return ret;
}

/* ══════════════════════════════════════════════════════════════════════
 * Lua functions
 * ══════════════════════════════════════════════════════════════════════ */

/**
 * ecc.ensure_identity() -> node_id_hex | nil, errmsg
 *
 * Idempotent: loads from NVS if available, generates and saves otherwise.
 * Returns the 64-char hex node_id on success.
 */
static int l_ensure_identity(lua_State *L)
{
    if (s_loaded) {
        lua_pushstring(L, s_node_id_hex);
        return 1;
    }

    esp_err_t ret = ecc_load_from_nvs();
    if (ret == ESP_ERR_NVS_NOT_FOUND) {
        ESP_LOGI(TAG, "No stored identity — generating new key pair");
        ret = ecc_generate_and_save();
    }
    if (ret != ESP_OK) {
        lua_pushnil(L);
        lua_pushfstring(L, "ensure_identity failed: %s", esp_err_to_name(ret));
        return 2;
    }
    lua_pushstring(L, s_node_id_hex);
    return 1;
}

/**
 * ecc.get_node_id() -> hex64 | nil
 *
 * Returns the cached node_id, or nil if ensure_identity() has not been called.
 */
static int l_get_node_id(lua_State *L)
{
    if (!s_loaded) {
        lua_pushnil(L);
        return 1;
    }
    lua_pushstring(L, s_node_id_hex);
    return 1;
}

/**
 * ecc.get_public_key() -> hex130 | nil
 *
 * Returns the 65-byte uncompressed P-256 public key as a 130-char hex string
 * (format: 04 || x || y).  Returns nil if ensure_identity() has not been called.
 */
static int l_get_public_key(lua_State *L)
{
    if (!s_loaded) {
        lua_pushnil(L);
        return 1;
    }
    char hex[ECC_PUB_HEX_LEN + 1];
    bytes_to_hex(s_pub_raw, ECC_PUB_RAW_LEN, hex, sizeof(hex));
    lua_pushstring(L, hex);
    return 1;
}

/**
 * C-level ECDSA P-256 sign. Signs SHA-256(msg) with the device private key and
 * writes the DER-encoded signature as hex into sig_hex_out. The private key is
 * loaded from NVS, used, and zeroed immediately. Shared by ecc.sign (Lua) and
 * external C callers.
 */
esp_err_t lua_module_ecc_sign(const uint8_t *msg, size_t msg_len,
                              char *sig_hex_out, size_t sig_hex_cap)
{
    esp_err_t    ret        = ESP_FAIL;
    int          mret       = 0;
    esp_err_t    err;
    nvs_handle_t nvs        = 0;
    bool         nvs_opened = false;
    size_t       priv_len;
    uint8_t      hash[ECC_NODE_ID_LEN];
    uint8_t      sig[ECC_SIG_DER_MAX];
    size_t       sig_len    = 0;
    uint8_t     *priv_raw   = NULL;

    mbedtls_entropy_context  *entropy  = NULL;
    mbedtls_ctr_drbg_context *ctr_drbg = NULL;
    mbedtls_ecdsa_context     ctx;

    mbedtls_ecdsa_init(&ctx);

    if (!s_loaded) {
        ret = ESP_ERR_INVALID_STATE;
        goto cleanup;
    }
    if (!msg || !sig_hex_out || sig_hex_cap < ECC_SIG_HEX_MAX) {
        ret = ESP_ERR_INVALID_ARG;
        goto cleanup;
    }

    entropy  = malloc(sizeof(mbedtls_entropy_context));
    ctr_drbg = malloc(sizeof(mbedtls_ctr_drbg_context));
    priv_raw = malloc(ECC_PRIV_RAW_LEN);
    if (!entropy || !ctr_drbg || !priv_raw) {
        ret = ESP_ERR_NO_MEM;
        goto cleanup;
    }
    mbedtls_entropy_init(entropy);
    mbedtls_ctr_drbg_init(ctr_drbg);

    mret = mbedtls_ctr_drbg_seed(ctr_drbg, mbedtls_entropy_func, entropy,
                                  (const uint8_t *)"ecc_sign", 8);
    if (mret != 0) {
        ESP_LOGE(TAG, "rng seed: -0x%04X", (unsigned)-mret);
        goto cleanup;
    }

    /* Load private scalar from NVS */
    err = nvs_open(ECC_NVS_NAMESPACE, NVS_READONLY, &nvs);
    if (err != ESP_OK) {
        ret = err;
        goto cleanup;
    }
    nvs_opened = true;
    priv_len   = ECC_PRIV_RAW_LEN;
    err = nvs_get_blob(nvs, ECC_NVS_KEY_PRIV, priv_raw, &priv_len);
    nvs_close(nvs);
    nvs_opened = false;
    if (err != ESP_OK || priv_len != ECC_PRIV_RAW_LEN) {
        ret = ESP_ERR_NVS_NOT_FOUND;
        goto cleanup;
    }

    /* Build ECDSA context: group + private scalar + cached public key */
    mret = mbedtls_ecp_group_load(&ctx.MBEDTLS_PRIVATE(grp),
                                   MBEDTLS_ECP_DP_SECP256R1);
    if (mret != 0) {
        ESP_LOGE(TAG, "group load: -0x%04X", (unsigned)-mret);
        goto cleanup;
    }
    mret = mbedtls_mpi_read_binary(&ctx.MBEDTLS_PRIVATE(d),
                                    priv_raw, ECC_PRIV_RAW_LEN);
    /* Zero the private scalar in the heap buffer immediately after loading */
    mbedtls_platform_zeroize(priv_raw, ECC_PRIV_RAW_LEN);
    if (mret != 0) {
        ESP_LOGE(TAG, "mpi read: -0x%04X", (unsigned)-mret);
        goto cleanup;
    }
    /* Set Q (cached public key) — required for mbedTLS consistency checks */
    mret = mbedtls_ecp_point_read_binary(&ctx.MBEDTLS_PRIVATE(grp),
                                          &ctx.MBEDTLS_PRIVATE(Q),
                                          s_pub_raw, ECC_PUB_RAW_LEN);
    if (mret != 0) {
        ESP_LOGE(TAG, "point read: -0x%04X", (unsigned)-mret);
        goto cleanup;
    }

    /* SHA-256(message), then ECDSA sign */
    mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
               msg, msg_len, hash);

    mret = mbedtls_ecdsa_write_signature(&ctx, MBEDTLS_MD_SHA256,
                                          hash, sizeof(hash),
                                          sig, sizeof(sig), &sig_len,
                                          mbedtls_ctr_drbg_random, ctr_drbg);
    if (mret != 0) {
        ESP_LOGE(TAG, "sign: -0x%04X", (unsigned)-mret);
        goto cleanup;
    }

    bytes_to_hex(sig, sig_len, sig_hex_out, sig_hex_cap);
    ret = ESP_OK;

cleanup:
    if (nvs_opened) {
        nvs_close(nvs);
    }
    if (priv_raw) {
        mbedtls_platform_zeroize(priv_raw, ECC_PRIV_RAW_LEN);
        free(priv_raw);
    }
    mbedtls_ecdsa_free(&ctx);
    if (ctr_drbg) {
        mbedtls_ctr_drbg_free(ctr_drbg);
        free(ctr_drbg);
    }
    if (entropy) {
        mbedtls_entropy_free(entropy);
        free(entropy);
    }
    return ret;
}

/**
 * ecc.sign(message) -> sig_hex | nil, errmsg
 *
 * Thin Lua wrapper over lua_module_ecc_sign().
 */
static int l_sign(lua_State *L)
{
    size_t      msg_len;
    const char *msg = luaL_checklstring(L, 1, &msg_len);
    char        sig_hex[ECC_SIG_HEX_MAX];

    esp_err_t err = lua_module_ecc_sign((const uint8_t *)msg, msg_len,
                                        sig_hex, sizeof(sig_hex));
    if (err != ESP_OK) {
        lua_pushnil(L);
        lua_pushstring(L, esp_err_to_name(err));
        return 2;
    }
    lua_pushstring(L, sig_hex);
    return 1;
}

/**
 * C-level ECDSA P-256 verify. Reconstructs the public key from pubkey_hex,
 * hashes msg with SHA-256 and checks the DER signature. *out_valid is true only
 * when the signature is valid. Shared by ecc.verify (Lua) and external callers.
 */
esp_err_t lua_module_ecc_verify(const uint8_t *msg, size_t msg_len,
                                const char *sig_hex, const char *pubkey_hex,
                                bool *out_valid)
{
    if (out_valid) {
        *out_valid = false;
    }
    if (!msg || !sig_hex || !pubkey_hex || !out_valid) {
        return ESP_ERR_INVALID_ARG;
    }

    size_t sig_hex_len = strlen(sig_hex);
    size_t pub_hex_len = strlen(pubkey_hex);
    if (pub_hex_len != ECC_PUB_HEX_LEN) {
        return ESP_ERR_INVALID_ARG;
    }
    if (sig_hex_len == 0 || sig_hex_len % 2 != 0 ||
        sig_hex_len > (size_t)(ECC_SIG_DER_MAX * 2)) {
        return ESP_ERR_INVALID_ARG;
    }

    uint8_t sig_der[ECC_SIG_DER_MAX];
    uint8_t pub_raw[ECC_PUB_RAW_LEN];
    uint8_t hash[ECC_NODE_ID_LEN];
    size_t  sig_len = sig_hex_len / 2;
    int     mret;

    if (hex_to_bytes(sig_hex, sig_hex_len, sig_der, sizeof(sig_der)) != ESP_OK ||
        hex_to_bytes(pubkey_hex, pub_hex_len, pub_raw, sizeof(pub_raw)) != ESP_OK) {
        return ESP_ERR_INVALID_ARG;
    }

    mbedtls_ecdsa_context ctx;
    mbedtls_ecdsa_init(&ctx);

    mret = mbedtls_ecp_group_load(&ctx.MBEDTLS_PRIVATE(grp),
                                   MBEDTLS_ECP_DP_SECP256R1);
    if (mret == 0) {
        mret = mbedtls_ecp_point_read_binary(&ctx.MBEDTLS_PRIVATE(grp),
                                              &ctx.MBEDTLS_PRIVATE(Q),
                                              pub_raw, ECC_PUB_RAW_LEN);
    }
    if (mret == 0) {
        mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                   msg, msg_len, hash);
        mret = mbedtls_ecdsa_read_signature(&ctx, hash, sizeof(hash),
                                            sig_der, sig_len);
        *out_valid = (mret == 0);
    }

    mbedtls_ecdsa_free(&ctx);
    return ESP_OK;
}

esp_err_t lua_module_ecc_ecdh(const char *peer_pubkey_hex,
                              uint8_t *out_secret, size_t out_cap)
{
    esp_err_t    ret        = ESP_FAIL;
    int          mret       = 0;
    esp_err_t    err;
    nvs_handle_t nvs        = 0;
    bool         nvs_opened = false;
    size_t       priv_len;
    uint8_t     *priv_raw   = NULL;
    uint8_t      peer_raw[ECC_PUB_RAW_LEN];

    mbedtls_entropy_context  *entropy  = NULL;
    mbedtls_ctr_drbg_context *ctr_drbg = NULL;
    mbedtls_ecp_group  grp;
    mbedtls_ecp_point  Q;       /* peer public point */
    mbedtls_mpi        d;       /* our private scalar */
    mbedtls_mpi        z;       /* shared secret (X coordinate) */

    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&Q);
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&z);

    if (!s_loaded) {
        ret = ESP_ERR_INVALID_STATE;
        goto cleanup;
    }
    if (!peer_pubkey_hex || !out_secret || out_cap < ECC_NODE_ID_LEN ||
        strlen(peer_pubkey_hex) != ECC_PUB_HEX_LEN) {
        ret = ESP_ERR_INVALID_ARG;
        goto cleanup;
    }
    if (hex_to_bytes(peer_pubkey_hex, ECC_PUB_HEX_LEN, peer_raw, sizeof(peer_raw)) != ESP_OK) {
        ret = ESP_ERR_INVALID_ARG;
        goto cleanup;
    }

    entropy  = malloc(sizeof(mbedtls_entropy_context));
    ctr_drbg = malloc(sizeof(mbedtls_ctr_drbg_context));
    priv_raw = malloc(ECC_PRIV_RAW_LEN);
    if (!entropy || !ctr_drbg || !priv_raw) {
        ret = ESP_ERR_NO_MEM;
        goto cleanup;
    }
    mbedtls_entropy_init(entropy);
    mbedtls_ctr_drbg_init(ctr_drbg);
    mret = mbedtls_ctr_drbg_seed(ctr_drbg, mbedtls_entropy_func, entropy,
                                  (const uint8_t *)"ecc_ecdh", 8);
    if (mret != 0) {
        ESP_LOGE(TAG, "rng seed: -0x%04X", (unsigned)-mret);
        goto cleanup;
    }

    mret = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);
    if (mret != 0) {
        ESP_LOGE(TAG, "group load: -0x%04X", (unsigned)-mret);
        goto cleanup;
    }
    mret = mbedtls_ecp_point_read_binary(&grp, &Q, peer_raw, ECC_PUB_RAW_LEN);
    if (mret == 0) {
        mret = mbedtls_ecp_check_pubkey(&grp, &Q);  /* reject off-curve points */
    }
    if (mret != 0) {
        ESP_LOGW(TAG, "peer point invalid: -0x%04X", (unsigned)-mret);
        ret = ESP_ERR_INVALID_ARG;
        goto cleanup;
    }

    /* Load our private scalar from NVS, then zero the heap copy at once. */
    err = nvs_open(ECC_NVS_NAMESPACE, NVS_READONLY, &nvs);
    if (err != ESP_OK) {
        ret = err;
        goto cleanup;
    }
    nvs_opened = true;
    priv_len   = ECC_PRIV_RAW_LEN;
    err = nvs_get_blob(nvs, ECC_NVS_KEY_PRIV, priv_raw, &priv_len);
    nvs_close(nvs);
    nvs_opened = false;
    if (err != ESP_OK || priv_len != ECC_PRIV_RAW_LEN) {
        ret = ESP_ERR_NVS_NOT_FOUND;
        goto cleanup;
    }
    mret = mbedtls_mpi_read_binary(&d, priv_raw, ECC_PRIV_RAW_LEN);
    mbedtls_platform_zeroize(priv_raw, ECC_PRIV_RAW_LEN);
    if (mret != 0) {
        ESP_LOGE(TAG, "mpi read: -0x%04X", (unsigned)-mret);
        goto cleanup;
    }

    /* z = X coordinate of (d · Q): the raw ECDH shared secret. */
    mret = mbedtls_ecdh_compute_shared(&grp, &z, &Q, &d,
                                       mbedtls_ctr_drbg_random, ctr_drbg);
    if (mret != 0) {
        ESP_LOGE(TAG, "ecdh: -0x%04X", (unsigned)-mret);
        goto cleanup;
    }
    mret = mbedtls_mpi_write_binary(&z, out_secret, ECC_NODE_ID_LEN);
    if (mret != 0) {
        ESP_LOGE(TAG, "mpi write: -0x%04X", (unsigned)-mret);
        goto cleanup;
    }
    ret = ESP_OK;

cleanup:
    if (nvs_opened) {
        nvs_close(nvs);
    }
    if (priv_raw) {
        mbedtls_platform_zeroize(priv_raw, ECC_PRIV_RAW_LEN);
        free(priv_raw);
    }
    mbedtls_mpi_free(&d);
    mbedtls_mpi_free(&z);     /* clears the shared secret from the mpi */
    mbedtls_ecp_point_free(&Q);
    mbedtls_ecp_group_free(&grp);
    if (ctr_drbg) {
        mbedtls_ctr_drbg_free(ctr_drbg);
        free(ctr_drbg);
    }
    if (entropy) {
        mbedtls_entropy_free(entropy);
        free(entropy);
    }
    return ret;
}

/**
 * ecc.verify(message, sig_hex, pub_key_hex) -> boolean
 *
 * Thin Lua wrapper over lua_module_ecc_verify().
 */
static int l_verify(lua_State *L)
{
    size_t      msg_len, sig_hex_len, pub_hex_len;
    const char *msg     = luaL_checklstring(L, 1, &msg_len);
    const char *sig_hex = luaL_checklstring(L, 2, &sig_hex_len);
    const char *pub_hex = luaL_checklstring(L, 3, &pub_hex_len);

    if (pub_hex_len != ECC_PUB_HEX_LEN) {
        return luaL_argerror(L, 3, "expected 130 hex chars (uncompressed P-256)");
    }
    if (sig_hex_len == 0 || sig_hex_len % 2 != 0 ||
        sig_hex_len > (size_t)(ECC_SIG_DER_MAX * 2)) {
        return luaL_argerror(L, 2, "invalid signature hex length");
    }

    bool valid = false;
    lua_module_ecc_verify((const uint8_t *)msg, msg_len, sig_hex, pub_hex, &valid);
    lua_pushboolean(L, valid);
    return 1;
}

/* ══════════════════════════════════════════════════════════════════════
 * C-level public API (usable before/without the Lua runtime)
 * ══════════════════════════════════════════════════════════════════════ */

esp_err_t lua_module_ecc_ensure_identity(void)
{
    if (s_loaded) {
        return ESP_OK;
    }
    esp_err_t ret = ecc_load_from_nvs();
    if (ret == ESP_ERR_NVS_NOT_FOUND) {
        ESP_LOGI(TAG, "No stored identity — generating new key pair");
        ret = ecc_generate_and_save();
    }
    return ret;
}

esp_err_t lua_module_ecc_get_node_id(char *buf, size_t buf_len)
{
    if (!s_loaded || buf_len < ECC_NODE_ID_HEX_LEN + 1) {
        return ESP_ERR_INVALID_STATE;
    }
    memcpy(buf, s_node_id_hex, ECC_NODE_ID_HEX_LEN + 1);
    return ESP_OK;
}

esp_err_t lua_module_ecc_get_public_key(char *buf, size_t buf_len)
{
    if (!s_loaded || buf_len < ECC_PUB_HEX_LEN + 1) {
        return ESP_ERR_INVALID_STATE;
    }
    bytes_to_hex(s_pub_raw, ECC_PUB_RAW_LEN, buf, buf_len);
    return ESP_OK;
}

/* ══════════════════════════════════════════════════════════════════════
 * Registration
 * ══════════════════════════════════════════════════════════════════════ */

int luaopen_ecc(lua_State *L)
{
    static const luaL_Reg funcs[] = {
        {"ensure_identity", l_ensure_identity},
        {"get_node_id",     l_get_node_id},
        {"get_public_key",  l_get_public_key},
        {"sign",            l_sign},
        {"verify",          l_verify},
        {NULL, NULL},
    };
    lua_newtable(L);
    luaL_setfuncs(L, funcs, 0);
    return 1;
}

esp_err_t lua_module_ecc_register(void)
{
    esp_err_t ret = lua_module_ecc_ensure_identity();
    if (ret != ESP_OK) {
        ESP_LOGW(TAG, "ensure_identity at startup: %s", esp_err_to_name(ret));
    }
    return cap_lua_register_module("ecc", luaopen_ecc);
}
